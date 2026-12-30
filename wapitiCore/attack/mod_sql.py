#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
# Copyright (C) 2008-2023 Nicolas Surribas
# Copyright (C) 2021-2024 Cyberwatch
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
import dataclasses
import difflib
import re
from math import ceil
from random import randint
from typing import Optional, Iterator

from bs4.builder import ParserRejectedMarkup
from httpx import ReadTimeout, RequestError, InvalidURL

from wapitiCore.main.log import log_red, log_orange, log_verbose, logging
from wapitiCore.attack.attack import Attack, Mutator, Parameter
from wapitiCore.language.vulnerability import Messages
from wapitiCore.definitions.sql import SqlInjectionFinding
from wapitiCore.definitions.internal_error import InternalErrorFinding
from wapitiCore.model import str_to_payloadinfo
from wapitiCore.net import Request, Response
from wapitiCore.net.request_repr import http_repr
from wapitiCore.parsers.html_parser import Html


@dataclasses.dataclass
class PayloadInfo:
    payload: str
    platform: str
    section: bool
    # The part of `payload` appended after the parameter's own (untouched) value. Used to
    # strip the payload's own reflection out of a response before comparing it to the
    # baseline, so a page that echoes the injected value back (e.g. a search results page)
    # isn't mistaken for "different" just because of that echo.
    injected_suffix: str = ""


# Two responses whose visible text is more similar than this are considered to be
# "the same page". Using a similarity ratio instead of an exact hash absorbs small
# dynamic bits (tokens, counters, timestamps) that would otherwise break blind detection.
BOOLEAN_MATCH_THRESHOLD = 0.95

# HTTP status returned by servers that rate-limit us. Such a response is not a
# trustworthy boolean signal and must not be mistaken for a "different page".
TOO_MANY_REQUESTS_STATUS = 429


def text_similarity(text_a: str, text_b: str) -> float:
    """Return a 0..1 similarity ratio between two texts (1.0 = identical)."""
    if text_a == text_b:
        return 1.0

    matcher = difflib.SequenceMatcher(None, text_a, text_b, autojunk=True)
    # quick_ratio() is a cheap upper bound: if it is already below the threshold,
    # the exact ratio is too, so we can skip the expensive computation.
    quick = matcher.quick_ratio()
    if quick < BOOLEAN_MATCH_THRESHOLD:
        return quick
    return matcher.ratio()


# From https://github.com/sqlmapproject/sqlmap/blob/master/data/xml/errors.xml
def _gap(head: str, tail: str, gap: str = ".", at_least_one: bool = False, flags: int = 0) -> re.Pattern:
    """Pattern for `head`, then some text made of `gap` characters, then `tail`.

    Written as "head.*?tail", the search restarts from every `head` of a line (or of the body) and
    reads up to its end each time: quadratic time on a response repeating `head` without `tail`.
    Here the text between both can't hold another `head`, so each part of the response is read once.
    What is found is the same: when a `head` is followed by a `tail`, so is the last `head` before
    that `tail`.

    With `at_least_one` the text can't be empty ("head.+tail"). The last `head` may then stand right
    before `tail`: it is taken as the end of the text following the previous `head`.
    """
    text = f"(?:(?!{head}){gap})"
    if at_least_one:
        return re.compile(f"{head}(?:{text}+|{text}*{head}){tail}", flags)
    return re.compile(f"{head}{text}*?{tail}", flags)


DBMS_ERROR_PATTERNS = {
    "MySQL": [
        _gap(r"SQL syntax", r"MySQL"),
        _gap(r"Warning", r"\Wmysqli?_"),
        re.compile(r"MySQLSyntaxErrorException"),
        re.compile(r"valid MySQL result"),
        re.compile(r"check the manual that (corresponds to|fits) your MySQL server version"),
        re.compile(r"Unknown column '[^ ]+' in 'field list'"),
        re.compile(r"MySqlClient\."),
        re.compile(r"com\.mysql\.jdbc"),
        re.compile(r"Zend_Db_(Adapter|Statement)_Mysqli_Exception"),
        re.compile(r"Pdo[./_\\]Mysql"),
        re.compile(r"MySqlException"),
        re.compile(r"SQLSTATE\[\d+\]: Syntax error or access violation")
    ],
    "MariaDB": [
        re.compile(r"check the manual that (corresponds to|fits) your MariaDB server version"),

    ],
    "Drizzle": [
        re.compile(r"check the manual that (corresponds to|fits) your Drizzle server version")
    ],
    "MemSQL": [
        re.compile(r"MemSQL does not support this type of query"),
        re.compile(r"is not supported by MemSQL"),
        re.compile(r"unsupported nested scalar subselect")
    ],
    "PostgreSQL": [
        _gap(r"PostgreSQL", r"ERROR"),
        _gap(r"Warning", r"\Wpg_"),
        re.compile(r"valid PostgreSQL result"),
        re.compile(r"Npgsql\."),
        re.compile(r"PG::SyntaxError:"),
        re.compile(r"org\.postgresql\.util\.PSQLException"),
        re.compile(r"ERROR:\s\ssyntax error at or near"),
        re.compile(r"ERROR: parser: parse error at or near"),
        re.compile(r"PostgreSQL query failed"),
        re.compile(r"org\.postgresql\.jdbc"),
        re.compile(r"Pdo[./_\\]Pgsql"),
        re.compile(r"PSQLException"),
    ],
    "Microsoft SQL Server": [
        _gap(r"Driver", r" SQL[\-\_\ ]*Server"),
        _gap(r"OLE DB", r" SQL Server"),
        _gap(r"\bSQL Server", r"Driver", gap="[^&lt;&quot;]", at_least_one=True),
        _gap(r"Warning", r"\W(mssql|sqlsrv)_"),
        _gap(r"\bSQL Server", r"[0-9a-fA-F]{8}", gap="[^&lt;&quot;]", at_least_one=True),
        re.compile(r"System\.Data\.SqlClient\.SqlException"),
        _gap(r"Exception", r"\bRoadhouse\.Cms\.", flags=re.DOTALL),
        re.compile(r"Microsoft SQL Native Client error '[0-9a-fA-F]{8}"),
        re.compile(r"\[SQL Server\]"),
        re.compile(r"ODBC SQL Server Driver"),
        re.compile(r"ODBC Driver \d+ for SQL Server"),
        re.compile(r"SQLServer JDBC Driver"),
        re.compile(r"com\.jnetdirect\.jsql"),
        re.compile(r"macromedia\.jdbc\.sqlserver"),
        re.compile(r"Zend_Db_(Adapter|Statement)_Sqlsrv_Exception"),
        re.compile(r"com\.microsoft\.sqlserver\.jdbc"),
        re.compile(r"Pdo[./_\\](Mssql|SqlSrv)"),
        re.compile(r"SQL(Srv|Server)Exception"),
    ],
    "Microsoft Access": [
        re.compile(r"Microsoft Access (\d+ )?Driver"),
        re.compile(r"JET Database Engine"),
        re.compile(r"Access Database Engine"),
        re.compile(r"ODBC Microsoft Access"),
        re.compile(r"Syntax error \(missing operator\) in query expression"),
    ],
    "Oracle": [
        re.compile(r"\bORA-\d{5}"),
        re.compile(r"Oracle error"),
        _gap(r"Oracle", r"Driver"),
        _gap(r"Warning", r"\W(oci|ora)_"),
        re.compile(r"quoted string not properly terminated"),
        re.compile(r"SQL command not properly ended"),
        re.compile(r"macromedia\.jdbc\.oracle"),
        re.compile(r"oracle\.jdbc"),
        re.compile(r"Zend_Db_(Adapter|Statement)_Oracle_Exception"),
        re.compile(r"Pdo[./_\\](Oracle|OCI)"),
        re.compile(r"OracleException"),
    ],
    "IBM DB2": [
        _gap(r"CLI Driver", r"DB2"),
        re.compile(r"DB2 SQL error"),
        re.compile(r"\bdb2_\w+\("),
        re.compile(r"SQLCODE[=:\d, -]+SQLSTATE"),
        re.compile(r"com\.ibm\.db2\.jcc"),
        re.compile(r"Zend_Db_(Adapter|Statement)_Db2_Exception"),
        re.compile(r"Pdo[./_\\]Ibm"),
        re.compile(r"DB2Exception"),
        re.compile(r"ibm_db_dbi\.ProgrammingError"),
    ],
    "Informix": [
        _gap(r"Warning", r"\Wifx_"),
        _gap(r"Exception", r"Informix"),
        re.compile(r"Informix ODBC Driver"),
        re.compile(r"ODBC Informix driver"),
        re.compile(r"com\.informix\.jdbc"),
        re.compile(r"weblogic\.jdbc\.informix"),
        re.compile(r"Pdo[./_\\]Informix"),
        re.compile(r"IfxException"),
    ],
    "Firebird": [
        re.compile(r"Dynamic SQL Error"),
        _gap(r"Warning", r"\Wibase_"),
        re.compile(r"org\.firebirdsql\.jdbc"),
        re.compile(r"Pdo[./_\\]Firebird"),

    ],
    "SQLite": [
        re.compile(r"SQLite/JDBCDriver"),
        re.compile(r"SQLite\.Exception"),
        re.compile(r"(Microsoft|System)\.Data\.SQLite\.SQLiteException"),
        _gap(r"Warning", r"\W(sqlite_|SQLite3::)"),
        re.compile(r"\[SQLITE_ERROR\]"),
        re.compile(r"Error: SQLITE_ERROR:"),  # OWASP Juice Shop
        re.compile(r"SQLite error \d+:"),
        re.compile(r"sqlite3.OperationalError:"),
        re.compile(r"SQLite3::SQLException"),
        re.compile(r"org\.sqlite\.JDBC"),
        re.compile(r"Pdo[./_\\]Sqlite"),
        re.compile(r"SQLiteException"),
    ],
    "SAP MaxDB": [
        _gap(r"SQL error", r"POS([0-9]+)"),
        _gap(r"Warning", r"\Wmaxdb_"),
        re.compile(r"DriverSapDB"),
        _gap(r"-3014", r"Invalid end of SQL statement"),
        re.compile(r"com\.sap\.dbtech\.jdbc"),
        _gap(r"\[-3008\]", r": Invalid keyword or missing delimiter"),
    ],
    "Sybase": [
        _gap(r"Warning", r"\Wsybase_"),
        re.compile(r"Sybase message"),
        _gap(r"Sybase", r"Server message"),
        re.compile(r"SybSQLException"),
        re.compile(r"Sybase\.Data\.AseClient"),
        re.compile(r"com\.sybase\.jdbc"),
    ],
    "Ingres": [
        _gap(r"Warning", r"\Wingres_"),
        re.compile(r"Ingres SQLSTATE"),
        _gap(r"Ingres\W", r"Driver"),
        re.compile(r"com\.ingres\.gcf\.jdbc"),
    ],
    "FrontBase": [
        re.compile(r"Exception (condition )?\d+\. Transaction rollback"),
        re.compile(r"com\.frontbase\.jdbc"),
        re.compile(r"Syntax error 1. Missing"),
        re.compile(r"(Semantic|Syntax) error [1-4]\d{2}\."),
    ],
    "HSQLDB": [
        re.compile(r"Unexpected end of command in statement \["),
        _gap(r"Unexpected token", r"in statement \["),
        re.compile(r"org\.hsqldb\.jdbc"),
    ],
    "H2": [
        re.compile(r"org\.h2\.jdbc"),
        re.compile(r"\[42000-192\]"),
    ],
    "MonetDB": [
        _gap(
            r"![0-9]{5}!", r"(failed|unexpected|error|syntax|expected|violation|exception)",
            gap=r"[^\n]", at_least_one=True
        ),
        re.compile(r"\[MonetDB\]\[ODBC Driver"),
        re.compile(r"nl\.cwi\.monetdb\.jdbc"),
    ],
    "Apache Derby": [
        re.compile(r"Syntax error: Encountered"),
        re.compile(r"org\.apache\.derby"),
        re.compile(r"ERROR 42X01"),
    ],
    "Vertica": [
        re.compile(r", Sqlstate: (3F|42).{3}, (Routine|Hint|Position):"),
        re.compile(r"/vertica/Parser/scan"),
        re.compile(r"com\.vertica\.jdbc"),
        re.compile(r"org\.jkiss\.dbeaver\.ext\.vertica"),
        re.compile(r"com\.vertica\.dsi\.dataengine"),
    ],
    "Mckoi": [
        re.compile(r"com\.mckoi\.JDBCDriver"),
        re.compile(r"com\.mckoi\.database\.jdbc"),
        re.compile(r"&lt;REGEX_LITERAL&gt;"),
    ],
    "Presto": [
        re.compile(r"com\.facebook\.presto\.jdbc"),
        re.compile(r"io\.prestosql\.jdbc"),
        re.compile(r"com\.simba\.presto\.jdbc"),
        re.compile(r"UNION query has different number of fields: \d+, \d+"),
    ],
    "Altibase": [
        re.compile(r"Altibase\.jdbc\.driver")
    ],
    "MimerSQL": [
        re.compile(r"com\.mimer\.jdbc"),
        _gap(r"Syntax error,", r"assumed to mean", gap=r"[^\n]", at_least_one=True),
    ],
    "CrateDB": [
        re.compile(r"io\.crate\.client\.jdbc"),
    ],
    "Cache": [
        re.compile(r"encountered after end of query"),
        re.compile(r"A comparison operator is required here"),
    ],
    "CockroachDB": [
        _gap(r"ERROR: at or near", r"SQLSTATE: 42601"),
        re.compile(r"node is not ready"),
        _gap(r"cockroach", r"error"),
    ],
    "ClickHouse": [
        re.compile(r"DB::Exception:"),
        re.compile(r"Code: \d+\. DB::Exception"),
        re.compile(r"ClickHouse exception"),
        re.compile(r"Syntax error: failed at position"),
    ],
    "Cassandra": [
        _gap(r"SyntaxException", r"line \d+:\d+"),
        re.compile(r"com\.datastax\.driver"),
        re.compile(r"InvalidQueryException"),
        re.compile(r"no viable alternative at input"),
    ],
    "TiDB": [
        re.compile(r"TiDB server"),
        _gap(r"ERROR \d+ \(HY000\)", r"TiDB"),
    ],
    "Redshift": [
        re.compile(r"com\.amazon\.redshift\.jdbc"),
        _gap(r"ERROR:", r"Redshift"),
        re.compile(r"Amazon Invalid operation:"),
    ],
}


# SQL comment markers used to truncate the rest of the query after an OR-based boolean
# injection, so the payload doesn't depend on the original condition ever matching a row
# (e.g. a LIKE pattern or a value that never matches) the way the AND-based technique does.
COMMENT_MARKERS = ("-- ", "#")


def generate_boolean_payloads(_: Request, __: Parameter) -> Iterator[PayloadInfo]:
    # payloads = []
    for use_parenthesis in (False, True):
        for separator in ("", "'", "\""):
            yield from generate_boolean_test_values(separator, use_parenthesis)

    for separator in ("'", "\""):
        for comment in COMMENT_MARKERS:
            yield from generate_boolean_comment_values(separator, comment)
    # return payloads


def generate_boolean_comment_values(separator: str, comment: str) -> Iterator[PayloadInfo]:
    # OR-based payloads that comment out the rest of the query instead of trying to keep
    # the trailing quotes/parentheses balanced like the AND-based technique. This catches
    # injections where the original condition can never be satisfied by construction
    # (e.g. a LIKE pattern, or a value that matches no row), which defeats the AND
    # technique regardless of what follows in the query.
    #
    # Polarity is inverted compared to the AND technique: there, a true condition
    # preserves the original (matching) outcome and a false one breaks it. Here the
    # original condition never matches to begin with, so a false OR'd condition leaves
    # the outcome unchanged (same as baseline) while a true one matches unconditionally
    # (differs from baseline, e.g. a login bypass).
    fmt_string = "[VALUE]{sep} OR {left_value}={right_value}{comment}"
    suffix_fmt = fmt_string[len("[VALUE]"):]

    for __ in range(2):
        value1 = randint(10, 99)
        value2 = randint(10, 99) + value1

        # OR'd condition is false: behaves like the unmodified request, response should
        # match the baseline
        yield PayloadInfo(
            payload=fmt_string.format(left_value=value1, right_value=value2, sep=separator, comment=comment),
            section=True,
            platform=f"c_{separator}_{comment}",
            injected_suffix=suffix_fmt.format(left_value=value1, right_value=value2, sep=separator, comment=comment),
        )

    for __ in range(2):
        value1 = randint(10, 99)

        # OR'd condition is always true: matches unconditionally, response should differ
        # from the baseline
        yield PayloadInfo(
            payload=fmt_string.format(left_value=value1, right_value=value1, sep=separator, comment=comment),
            section=False,
            platform=f"c_{separator}_{comment}",
            injected_suffix=suffix_fmt.format(left_value=value1, right_value=value1, sep=separator, comment=comment),
        )


def generate_boolean_test_values(separator: str, parenthesis: bool) -> Iterator[PayloadInfo]:
    fmt_string = (
        "[VALUE]{sep} AND {left_value}={right_value} AND {sep}{padding_value}{sep}={sep}{padding_value}",
        "[VALUE]{sep}) AND {left_value}={right_value} AND ({sep}{padding_value}{sep}={sep}{padding_value}"
    )[parenthesis]
    suffix_fmt = fmt_string[len("[VALUE]"):]

    for __ in range(2):
        value1 = randint(10, 99)
        value2 = randint(10, 99) + value1
        padding_value = randint(10, 99)

        # First two payloads give negative tests
        yield PayloadInfo(
            payload=fmt_string.format(
                left_value=value1,
                right_value=value2,
                padding_value=padding_value,
                sep=separator
            ),
            section=False,
            platform=f"{'p' if parenthesis else ''}_{separator}",
            injected_suffix=suffix_fmt.format(
                left_value=value1,
                right_value=value2,
                padding_value=padding_value,
                sep=separator
            ),
        )

    for __ in range(2):
        value1 = randint(10, 99)
        padding_value = randint(10, 99)

        # Last two payloads give positive tests
        yield PayloadInfo(
            payload=fmt_string.format(
                left_value=value1,
                right_value=value1,
                padding_value=padding_value,
                sep=separator,
            ),
            section=True,
            platform=f"{'p' if parenthesis else ''}_{separator}",
            injected_suffix=suffix_fmt.format(
                left_value=value1,
                right_value=value1,
                padding_value=padding_value,
                sep=separator,
            ),
        )


def find_pattern_in_response(data):
    # Check for SQL DBMS specific patterns
    for dbms, regex_list in DBMS_ERROR_PATTERNS.items():
        for regex in regex_list:
            if regex.search(data):
                return f"SQL Injection (DBMS: {dbms})"

    # Define a mapping of patterns to their corresponding injection types
    pattern_to_injection = {
        # .NET / Java
        "Unclosed quotation mark after the character string": ".NET SQL Injection",
        "StatementCallback; bad SQL grammar": "Spring JDBC Injection",
        # XPath
        "XPathException": "XPath Injection",
        "Warning: SimpleXMLElement::xpath():": "XPath Injection",
        "Error parsing XPath": "XPath Injection",
        # Python frameworks
        "sqlalchemy.exc.": "Python SQLAlchemy SQL Injection",
        "django.db.utils.": "Django ORM SQL Injection",
        # Ruby frameworks
        "ActiveRecord::StatementInvalid": "Ruby on Rails SQL Injection",
        "Sequel::DatabaseError": "Ruby Sequel SQL Injection",
        # PHP frameworks
        "PDOException": "PHP PDO SQL Injection",
        "Doctrine\\DBAL\\Exception": "Doctrine DBAL SQL Injection",
        # Node.js ORMs
        "PrismaClientKnownRequestError": "Prisma SQL Injection",
        "knex: error": "Knex.js SQL Injection",
        "SequelizeDatabaseError": "Sequelize SQL Injection",
        "TypeORMError": "TypeORM SQL Injection",
    }

    # Check for each pattern
    for pattern, injection_type in pattern_to_injection.items():
        if pattern in data:
            return injection_type

    # Default return
    return ""


class ModuleSql(Attack):
    """
    Detect SQL (also XPath) injection vulnerabilities using error-based or boolean-based (blind) techniques.
    """
    time_to_sleep = 6
    name = "sql"
    payloads = ["[VALUE]\xBF'\"("]
    parallelize_attacks = True

    def __init__(self, crawler, persister, attack_options, crawler_configuration):
        super().__init__(crawler, persister, attack_options, crawler_configuration)
        self.mutator = self.get_mutator()
        self.time_to_sleep = ceil(attack_options.get("timeout", self.time_to_sleep)) + 1

    async def is_false_positive(self, request):
        try:
            response = await self.crawler.async_send(request)
        except RequestError:
            self.network_errors += 1
        except InvalidURL:
            return False
        else:
            if find_pattern_in_response(response.content):
                return True
        return False

    async def attack(self, request: Request, response: Optional[Response] = None):
        vulnerable_parameters = await self.error_based_attack(request)
        await self.boolean_based_attack(request, vulnerable_parameters)

    async def error_based_attack(self, request: Request):
        page = request.path
        saw_internal_error = False
        current_parameter = None
        vulnerable_parameter = False
        vulnerable_parameters = set()

        for mutated_request, parameter, __ in self.mutator.mutate(
                request,
                str_to_payloadinfo(self.payloads),
        ):
            if current_parameter != parameter:
                # Forget what we know about current parameter
                current_parameter = parameter
                vulnerable_parameter = False
            elif vulnerable_parameter:
                # If parameter is vulnerable, just skip till next parameter
                continue

            log_verbose(f"[¨] {mutated_request}")

            try:
                response = await self.crawler.async_send(mutated_request)
            except RequestError:
                self.network_errors += 1
            except InvalidURL:
                continue
            else:
                vuln_info = find_pattern_in_response(response.content)
                if vuln_info and not await self.is_false_positive(request):
                    # An error message implies that a vulnerability may exist
                    if parameter.is_qs_injection:
                        vuln_message = Messages.MSG_QS_INJECT.format(vuln_info, page)
                    else:
                        vuln_message = f"{vuln_info} via injection in the parameter {parameter.display_name}"

                    await self.add_critical(
                        finding_class=SqlInjectionFinding,
                        request=mutated_request,
                        info=vuln_message,
                        parameter=parameter.display_name,
                        response=response
                    )

                    log_red("---")
                    log_red(
                        Messages.MSG_QS_INJECT if parameter.is_qs_injection else Messages.MSG_PARAM_INJECT,
                        vuln_info,
                        page,
                        parameter.display_name
                    )
                    log_red(Messages.MSG_EVIL_REQUEST)
                    log_red(http_repr(mutated_request))
                    log_red("---")

                    # We reached maximum exploitation for this parameter, don't send more payloads
                    vulnerable_parameter = True
                    vulnerable_parameters.add(parameter.display_name)

                elif response.is_server_error and not saw_internal_error:
                    saw_internal_error = True
                    if parameter.is_qs_injection:
                        anom_msg = Messages.MSG_QS_500
                    else:
                        anom_msg = Messages.MSG_PARAM_500.format(parameter.display_name)

                    await self.add_high(
                        finding_class=InternalErrorFinding,
                        request=mutated_request,
                        info=anom_msg,
                        parameter=parameter.display_name,
                        response=response
                    )

                    log_orange("---")
                    log_orange(Messages.MSG_500, page)
                    log_orange(Messages.MSG_EVIL_REQUEST)
                    log_orange(http_repr(mutated_request))
                    log_orange("---")
                    log_orange("---")

        return vulnerable_parameters

    async def _get_stable_baseline(self, request: Request):
        """Sample the request twice and return (status, redirect, text) if the page is
        stable enough for boolean comparison, otherwise None.

        Returns None when the server is rate-limiting us or erroring out, when the status
        flaps between two identical requests, or when the visible text changes between
        them (dynamic page). In those cases boolean comparison cannot be trusted and would
        yield false positives (or false negatives)."""
        try:
            first = await self.crawler.async_send(request)
            second = await self.crawler.async_send(request)
            first_text = Html(first.content, request.url).text_only
            second_text = Html(second.content, request.url).text_only
        except (ReadTimeout, RequestError):
            self.network_errors += 1
            return None
        except ParserRejectedMarkup as exc:
            logging.warning(exc)
            return None

        if (
            first.is_server_error
            or first.status == TOO_MANY_REQUESTS_STATUS
            or second.status != first.status
            or text_similarity(first_text, second_text) < BOOLEAN_MATCH_THRESHOLD
        ):
            return None

        return first.status, first.redirection_url, first_text

    async def boolean_based_attack(self, request: Request, parameters_to_skip: set):
        baseline = await self._get_stable_baseline(request)
        if baseline is None:
            return
        good_status, good_redirect, good_text = baseline

        methods = ""
        if self.do_get:
            methods += "G"
        if self.do_post:
            methods += "PF"

        mutator = Mutator(
            methods=methods,
            qs_inject=self.must_attack_query_string,
            skip=self.options.get("skipped_parameters", set()) | parameters_to_skip,
            max_same_name=self.max_same_name
        )

        page = request.path

        current_parameter = None
        skip_till_next_parameter = False
        current_session = None
        test_results = []
        last_mutated_request = None
        last_response = None

        for mutated_request, parameter, payload_info in mutator.mutate(request, generate_boolean_payloads):

            # Make sure we always pass through the following block to see changes of payloads formats
            if current_session != payload_info.platform:
                # We start a new set of payloads, let's analyse results for previous ones
                if test_results and all(test_results):
                    # We got a winner
                    skip_till_next_parameter = True
                    vuln_info = "SQL Injection"

                    if current_parameter.is_qs_injection:
                        vuln_message = Messages.MSG_QS_INJECT.format(vuln_info, page)
                    else:
                        vuln_message = f"{vuln_info} via injection in the parameter {current_parameter.name}"

                    await self.add_critical(
                        finding_class=SqlInjectionFinding,
                        request=last_mutated_request,
                        info=vuln_message,
                        parameter=current_parameter.name,
                        response=last_response
                    )

                    log_red("---")
                    log_red(
                        Messages.MSG_QS_INJECT if current_parameter.is_qs_injection else Messages.MSG_PARAM_INJECT,
                        vuln_info,
                        page,
                        current_parameter.name
                    )
                    log_red(Messages.MSG_EVIL_REQUEST)
                    log_red(http_repr(last_mutated_request))
                    log_red("---")

                # Don't forget to reset session and results
                current_session = payload_info.platform
                test_results = []

            if current_parameter != parameter:
                # Start attacking a new parameter, forget every state we kept
                current_parameter = parameter
                skip_till_next_parameter = False
            elif skip_till_next_parameter:
                # If parameter is vulnerable, just skip till next parameter
                continue

            if test_results and not all(test_results):
                # No need to go further: one of the tests was wrong
                continue

            log_verbose(f"[¨] {mutated_request}")

            try:
                response = await self.crawler.async_send(mutated_request)
            except RequestError:
                self.network_errors += 1
                # We need all cases to make sure SQLi is there
                test_results.append(False)
                continue
            except InvalidURL:
                test_results.append(False)
                continue

            # A rate-limit response is not a trustworthy boolean signal: don't let it count
            # as a legitimate "different page", which would otherwise satisfy a
            # false-section test and cause a false positive.
            if response.status == TOO_MANY_REQUESTS_STATUS:
                test_results.append(False)
                continue

            if response.is_server_error:
                # The baseline is confirmed stable and non-erroring, so a server error here
                # is a genuine "differs from baseline" signal (e.g. a broken injected query
                # crashing the backend), not noise — let it flow through the normal
                # comparison logic below.
                comparison = False
            else:
                resp_text = Html(response.content, url=mutated_request.url).text_only
                # The injected suffix itself may be reflected back in the page (e.g. a
                # search page echoing the query). Strip it before comparing, otherwise it
                # differs deterministically between the "true" and "false" payloads
                # regardless of the actual SQL outcome, which can fool the similarity ratio
                # into a false positive.
                if payload_info.injected_suffix:
                    resp_text = resp_text.replace(payload_info.injected_suffix, "")
                comparison = (
                        response.status == good_status and
                        response.redirection_url == good_redirect and
                        text_similarity(resp_text, good_text) >= BOOLEAN_MATCH_THRESHOLD
                )

            test_results.append(comparison == (payload_info.section is True))
            last_mutated_request = mutated_request
            last_response = response
