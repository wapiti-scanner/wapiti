import asyncio
import contextlib
import signal
import sys
from enum import Enum
from importlib import import_module
from io import StringIO
from operator import attrgetter
from pathlib import Path
from traceback import print_tb
from typing import List, Dict, Optional, Set, AsyncIterator, Tuple, Type, TYPE_CHECKING
from uuid import uuid1

from httpx import RequestError, InvalidURL, __version__ as httpx_version

from wapitiCore import WAPITI_VERSION
from wapitiCore.controller.exceptions import InvalidOptionValue, UpdateError
from wapitiCore.main.log import logging, log_green, log_blue, log_yellow
from wapitiCore.attack.attack import Attack, AttackProtocol
from wapitiCore.attack.modules.core import all_modules, ModuleActivationSettings
from wapitiCore.net import Request, Response
from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net.crawler import AsyncCrawler

if TYPE_CHECKING:
    # passive_scanner imports this module, a runtime import would be circular
    from wapitiCore.attack.passive_scanner import PassiveScanner


class UserChoice(Enum):
    REPORT = "r"
    NEXT = "n"
    QUIT = "q"
    CONTINUE = "c"


def module_to_class_name(module_name: str) -> str:
    return "Module" + module_name.removeprefix("mod_").title().replace("_", "")


def activate_method_module(module: AttackProtocol, method: str, status: bool):
    method = method.lower()
    if not method:
        module.do_get = module.do_post = status
    elif method == "get":
        module.do_get = status
    elif method == "post":
        module.do_post = status


class PassiveTeeCrawler:
    """Crawler wrapper feeding every response received by an attack module to the passive scanner.

    Attack modules only ever send requests through ``crawler.async_send``, so that is the only
    method intercepted: any other attribute (async_get, async_request...) is forwarded untouched
    to the wrapped crawler.
    """

    def __init__(self, crawler: AsyncCrawler, passive_scanner: "PassiveScanner"):
        self._crawler = crawler
        self._passive_scanner = passive_scanner

    async def async_send(
            self,
            request: Request,
            headers: dict = None,
            follow_redirects: bool = False,
            stream: bool = False,
            timeout: float = None,
            allow_offsite_redirects: bool = False,
            *,
            max_size: Optional[int] = None,
    ) -> Response:
        # Same signature as AsyncCrawler.async_send, so that positional calls such as
        # async_send(request, headers, follow_redirects, True) are understood as well.
        response = await self._crawler.async_send(
            request,
            headers=headers,
            follow_redirects=follow_redirects,
            stream=stream,
            timeout=timeout,
            allow_offsite_redirects=allow_offsite_redirects,
            max_size=max_size,
        )
        # The body of a streamed response is not loaded yet, reading it here would steal it
        # from the attack module.
        if not stream:
            try:
                await self._passive_scanner.scan_attack_response(request, response)
            except Exception:  # pylint: disable=broad-except
                # Passive analysis must never break an attack
                logging.exception("[!] Passive scan of an attack response failed")
        return response

    def __getattr__(self, name):
        return getattr(self._crawler, name)


class ActiveScanner:
    def __init__(
        self,
        persister,
        crawler_configuration,
        verbosity: int = 1,
        passive_scanner: Optional["PassiveScanner"] = None,
    ):
        """
        Initialize the ActiveScanner object

        :param persister: The persister object which will store the results
        :type persister: wapitiCore.persister.Persister
        :param crawler_configuration: The crawler configuration
        :type crawler_configuration: wapitiCore.crawler.CrawlerConfiguration
        :param verbosity: The verbosity level
        :type verbosity: int
        :param passive_scanner: If set, responses of attack modules are also analysed by passive modules
        :type passive_scanner: wapitiCore.attack.passive_scanner.PassiveScanner
        """
        self.persister = persister
        self._passive_scanner = passive_scanner
        self.attack_options = {}
        self.crawler_configuration = crawler_configuration
        self.verbosity = verbosity
        self._activated_modules: ModuleActivationSettings = {}
        self._current_attack_task: Optional[asyncio.Task] = None
        self._bug_report = True
        self._max_attack_time = None
        self._user_choice = UserChoice.CONTINUE
        self._menu_shown = False
        self._modules: Dict[str, Type[Attack]] = self._load_attack_modules()
        if self._passive_scanner is not None:
            self._passive_scanner.set_error_handler(self.report_passive_module_error)

    @staticmethod
    def _load_attack_modules() -> Dict[str, Type[Attack]]:
        modules = {}
        modules_directory = Path(__file__).parent
        for module_file in modules_directory.glob("mod_*.py"):
            try:
                try:
                    mod = import_module("wapitiCore.attack." + module_file.stem)
                except ImportError as error:
                    logging.error("[!] Unable to import module %s: %s", module_file.stem, error)
                    continue

                class_name = module_to_class_name(module_file.stem)
                class_ = getattr(mod, class_name)
                modules[module_file.stem] = class_
            except Exception:  # pylint: disable=broad-except
                # Catch every possible exception and print it
                logging.exception("[!] Module %s seems broken and will be skipped", module_file.stem)
                continue

        return modules

    def set_modules(self, options: ModuleActivationSettings):
        """Activate or deactivate (default) all attacks"""
        self._activated_modules = options

    def set_attack_options(self, options: dict = None):
        self.attack_options = options if isinstance(options, dict) else {}

    def set_max_attack_time(self, seconds: float):
        self._max_attack_time = seconds

    def set_bug_reporting(self, value: bool):
        self._bug_report = value

    def set_verbosity(self, verbosity: int):
        self.verbosity = verbosity

    async def init_attack_modules(self, crawler: AsyncCrawler) -> List[Attack]:
        modules = []
        for mod_name, class_ in self._modules.items():
            if class_.name not in self._activated_modules:
                continue

            # Modules opting out (brute-force, fingerprinting...) get the raw crawler: no overhead at all
            if self._passive_scanner is not None and getattr(class_, "passive_scan_responses", False):
                module_crawler = PassiveTeeCrawler(crawler, self._passive_scanner)
            else:
                module_crawler = crawler

            try:
                class_instance = class_(
                    module_crawler,
                    self.persister,
                    self.attack_options,
                    self.crawler_configuration,
                )
            except Exception:  # pylint: disable=broad-except
                # Catch every possible exception and print it
                logging.exception("[!] Module %s seems broken and will be skipped", mod_name)
                continue

            for method in ("GET", "POST"):
                activate_method_module(class_instance, method, method in self._activated_modules[class_.name])

            modules.append(class_instance)

        return sorted(modules, key=attrgetter("PRIORITY"))

    async def update(self, requested_modules: str = "all") -> bool:
        """Update modules that implement an update method. Returns False if at least one update failed."""
        success = True
        modules = all_modules if (not requested_modules or requested_modules == "all") else requested_modules.split(",")

        async with AsyncCrawler.with_configuration(self.crawler_configuration) as crawler:
            for mod_name in modules:
                try:
                    mod = import_module("wapitiCore.attack.mod_" + mod_name)
                except ImportError:
                    continue

                class_ = getattr(mod, module_to_class_name(mod_name))
                if not hasattr(class_, "update"):
                    continue

                logging.info("Updating module %s", mod_name)
                try:
                    # Creating the module can fail too: it creates the config directory
                    class_instance = class_(
                        crawler,
                        self.persister,
                        self.attack_options,
                        self.crawler_configuration,
                    )
                    await class_instance.update()
                except (UpdateError, RequestError, InvalidOptionValue, ValueError, OSError) as exception:
                    # Failures the modules expect. Anything else is a bug, and must not be hidden.
                    logging.error("[!] Update of module %s failed: %s", mod_name, str(exception) or repr(exception))
                    success = False
                else:
                    log_green("Update done.")

        return success

    async def load_resources_for_module(self, module: Attack) -> AsyncIterator[Tuple[Request, Response]]:
        """
        Load resources for a given attack module by yielding requests and responses.

        This function asynchronously yields pairs of requests and responses for the specified
        attack module. It retrieves GET resources if `module.do_get` is True, and POST resources
        if `module.do_post` is True. These resources are fetched from the persister, which stores
        the crawled data.

        Args:
            module (Attack): The attack module for which resources are to be loaded.

        Yields:
            AsyncIterator[Tuple[Request, Response]]: An asynchronous iterator of request-response pairs.
        """
        if module.do_get:
            async for request, response in self.persister.get_links(attack_module=module.name):
                yield request, response

        if module.do_post:
            async for request, response in self.persister.get_forms(attack_module=module.name):
                yield request, response

    async def _attack_wrapper(
        self,
        attack_module: Attack,
        request: Request,
        response: Response,
        attacked_ids: Set[int],
        semaphore: asyncio.Semaphore
    ):
        async with semaphore:
            try:
                if await attack_module.must_attack(request, response):
                    if self.verbosity > 0:
                        logging.info("[+] %s", request)
                    await attack_module.attack(request, response)
            except RequestError:
                await asyncio.sleep(1)
            except InvalidURL:
                pass
            except Exception as exception:  # pylint: disable=broad-except
                # If the attack task was cancelled, DB connection errors during
                # cleanup are expected side effects, not real bugs.
                if self._current_attack_task is not None and self._current_attack_task.cancelled():
                    return
                exception_traceback = sys.exc_info()[2]
                logging.exception("An exception occurred in module %s", attack_module.name)
                if self._bug_report:
                    await self.send_bug_report(
                        exception,
                        exception_traceback,
                        attack_module.name,
                        request
                    )
            else:
                if request.path_id is not None:
                    attacked_ids.add(request.path_id)

    async def load_and_attack(self, attack_module: Attack, attacked_ids: Set[int]) -> None:
        parallel_tasks_count = self.attack_options.get("tasks", 10)
        if attack_module.parallelize_attacks and parallel_tasks_count > 1:
            tasks = []
            semaphore = asyncio.Semaphore(parallel_tasks_count)
            async for original_request, original_response in self.load_resources_for_module(attack_module):
                tasks.append(
                    self._attack_wrapper(
                        attack_module,
                        original_request,
                        original_response,
                        attacked_ids,
                        semaphore
                    )
                )
            await asyncio.gather(*tasks)
        else:
            original_request: Request
            original_response: Response
            async for original_request, original_response in self.load_resources_for_module(attack_module):
                try:
                    if await attack_module.must_attack(original_request, original_response):
                        if self.verbosity > 0:
                            logging.info("[+] %s", original_request)

                        await attack_module.attack(original_request, original_response)

                except RequestError:
                    # Hmm, it should be caught inside the module
                    await asyncio.sleep(1)
                    continue
                except Exception as exception:  # pylint: disable=broad-except
                    # Catch every possible exception and print it
                    exception_traceback = sys.exc_info()[2]
                    logging.exception("An exception occurred in module %s", attack_module.name)

                    if self._bug_report:
                        await self.send_bug_report(
                            exception,
                            exception_traceback,
                            attack_module.name,
                            original_request
                        )
                else:
                    if original_request.path_id is not None:
                        attacked_ids.add(original_request.path_id)

    def handle_user_interruption(self, _, __) -> None:
        """
        Attack handler for Ctrl+C interruption.
        """
        if self._menu_shown:
            # Second Ctrl+C while the menu waits for an answer: interrupt that read (handled below)
            raise KeyboardInterrupt

        self._menu_shown = True
        try:
            try:
                choice = self._ask_user_choice()
            except (EOFError, RuntimeError, OSError, KeyboardInterrupt):
                # No answer can be read: standard input is closed (non-interactive run) or lost, standard output
                # is broken, or a second Ctrl+C interrupted the menu. Stop and write the report.
                with contextlib.suppress(OSError, KeyboardInterrupt):
                    print("No answer can be read, generating the report.")
                choice = UserChoice.REPORT

            self._user_choice = choice
            if choice != UserChoice.CONTINUE and self._current_attack_task is not None:
                self._current_attack_task.cancel()
        finally:
            self._menu_shown = False

    @staticmethod
    def _ask_user_choice() -> UserChoice:
        print("Attack process was interrupted. Do you want to:")
        print("\tr) stop everything here and generate the (R)eport")
        print("\tn) move to the (N)ext attack module (if any)")
        print("\tq) (Q)uit without generating the report")
        print("\tc) (C)ontinue the current attack")

        while True:
            try:
                return UserChoice(input("? ").strip().lower())
            except (UnicodeDecodeError, ValueError):
                print("Invalid choice. Valid choices are r, n, q, and c.")

    async def run_attack_module(self, attack_module):
        """Run a single attack module, handling persistence and timeouts."""
        log_yellow(f"[*] Launching module {attack_module.name}")

        already_attacked = await self.persister.count_attacked(attack_module.name)
        if already_attacked:
            log_blue(
                "[*] {0} pages were previously attacked and will be skipped",
                already_attacked
            )

        attacked_ids = set()

        try:
            await asyncio.wait_for(
                self.load_and_attack(attack_module, attacked_ids),
                self._max_attack_time
            )
        except asyncio.TimeoutError:
            logging.info(
                "Max attack time was reached for module %s, stopping.", attack_module.name
            )
        finally:
            # In ALL cases we want to persist the IDs of requests that have been attacked so far
            # especially if the user it ctrl+c
            await self.persister.set_attacked(attacked_ids, attack_module.name)

            # We also want to check the external endpoints to see if some attacks succeeded despite the module being
            # potentially stopped
            if hasattr(attack_module, "finish"):
                await attack_module.finish()

            if attack_module.network_errors:
                logging.warning("%s requests were skipped due to network issues", attack_module.network_errors)

    async def attack(self) -> bool:
        """Launch the attacks based on the preferences set by the command line"""
        async with AsyncCrawler.with_configuration(self.crawler_configuration) as crawler:
            attack_modules = await self.init_attack_modules(crawler)

            if not attack_modules:
                # Only passive modules were selected or only the crawl was made
                return True

            if self._passive_scanner is not None:
                # When the crawl is skipped (--skip-crawl, resumed attack) the passive state was never
                # loaded: restore it so alerts already reported during the crawl stay deduplicated.
                await self._passive_scanner.restore_state()

            for attack_module in attack_modules:
                if attack_module.do_get is False and attack_module.do_post is False:
                    continue

                print('')
                if attack_module.require:
                    attack_name_list = [
                        attack.name for attack in attack_modules
                        if attack.name in attack_module.require and (attack.do_get or attack.do_post)
                    ]

                    if attack_module.require != attack_name_list:
                        logging.error("[!] Missing dependencies for module %s:", attack_module.name)
                        logging.error("  %s", ",".join(
                            [attack for attack in attack_module.require if attack not in attack_name_list]
                        ))
                        continue

                    attack_module.load_require(
                        [attack for attack in attack_modules if attack.name in attack_module.require]
                    )

                # Create and run each attack module as an asyncio task
                self._current_attack_task = asyncio.create_task(
                    self.run_attack_module(attack_module)
                )

                # Setup signal handler to prompt the user for task cancellation
                signal.signal(signal.SIGINT, self.handle_user_interruption)

                try:
                    await self._current_attack_task  # Await the attack module task
                except asyncio.CancelledError:
                    # The user chose to stop the current module
                    pass
                finally:
                    # Clean up the signal handler for the next loop
                    signal.signal(signal.SIGINT, signal.SIG_DFL)

                # As the handler directly continues or cancels the current_attack_task module, we don't have
                # cases where we have to call `continue`. Just check for the two other options
                if self._user_choice in (UserChoice.REPORT, UserChoice.QUIT):
                    break

            if self._passive_scanner is not None:
                # The report reads the suppressed alerts counters from the persisted state
                await self._passive_scanner.persist_state()

            if self._user_choice == UserChoice.QUIT:
                await self.persister.close()
                return False

            return True

    async def report_passive_module_error(self, exception: Exception, module_name: str, request: Request):
        if self._bug_report:
            await self.send_bug_report(exception, exception.__traceback__, module_name, request)

    async def send_bug_report(self, exception: Exception, traceback_, module_name: str, original_request: Request):
        # The report is built in memory: a file written in the current directory was left behind
        # whenever the upload failed with something other than a RequestError (or was cancelled).
        report_name = str(uuid1())
        report = StringIO()
        print_tb(traceback_, file=report)
        print(f"{exception.__class__.__name__}: {exception}", file=report)
        print(f"Occurred in {module_name} on {original_request}", file=report)
        print(f"Wapiti {WAPITI_VERSION}. httpx {httpx_version}. OS {sys.platform}", file=report)

        upload_request = Request(
            "https://wapiti3.ovh/upload.php",
            file_params=[
                ["crash_report", (report_name, report.getvalue().encode("utf-8", errors="replace"), "text/plain")]
            ]
        )
        # The scan configuration is not reused: its headers (-H, --jwt, --cookie-value), cookies and HTTP
        # credentials are meant for the target and must not reach the server collecting the reports.
        # The certificate is checked whatever --verify-ssl says: this server is not the target.
        upload_configuration = CrawlerConfiguration(
            Request("https://wapiti3.ovh/"),
            timeout=self.crawler_configuration.timeout,
            secure=True,
            proxy=self.crawler_configuration.proxy,
        )
        async with AsyncCrawler.with_configuration(upload_configuration) as crawler:
            try:
                page = await crawler.async_send(upload_request)
                log_blue(f"Sending crash report {report_name} ... {page.content}")
            except RequestError:
                logging.error("Error sending crash report")
