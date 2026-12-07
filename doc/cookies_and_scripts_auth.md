# Authentication with cookies
Wapiti allow different authentications systems but the ones with cookies deserve to be explained in order to avoid any unexpected behavior or crash from Wapiti. 

## Cookies
As you may have seen, you can pass a file to Wapiti using ``-c`` or ``--cookie`` following the path of a file. If you don't want to use wapiti-getcookie as explained in the documentation but write your own, the ``COOKIE_FILE`` should be structured that way:
```JSON
{
    ".a-domain.com": {
        "/a/specific/valid/path": {
            "the_cookie_name": {
                "value": "0123456789abcdefghijklmnopqrstuvwxyz",
                "version": 0,
                "secure": false,
                "expires": null,
                "port": null
            }
        }
    },
    ".another-domain.xyz": {
        "/":{
            "another_cookie":{
                "value": "468546584",
                "version": 0,
                "secure": false,
                "expires": null,
                "port": null
            }
        }    
    }
}
```
Every fields above is mandatory and allow to set each cookie for each domains (or subdomains) for each paths Wapiti may come across.  

## Python plugin script

Some web authentication mechanisms rely on tokens received in XML/JSON responses or set by JavaScript.
Some websites also ask for a human validation (solving a captcha, answering a simple question, etc).

Wapiti will never support every authentication mechanism, so you can bring your own authentication script.
The principle was first described in [PR #325](https://github.com/wapiti-scanner/wapiti/pull/325).

The way it works is:
- give the path of a Python script with the ``--form-script`` option
- the script must define an async function called ``run`` with the following prototype:

```Python
async def run(
    crawler_configuration: CrawlerConfiguration,
    form_credential: Optional[FormCredential],
    headless: str = "no",
)
```

- ``crawler_configuration`` holds the settings of the scan (proxy, timeout, headers, cookies...)
- ``form_credential`` holds the values of ``--form-user``, ``--form-password`` and ``--form-url`` (attributes
  ``username``, ``password`` and ``url``), or is ``None`` if these options were not given
- ``headless`` is the value of the ``--headless`` option

It is up to the script to do whatever it needs to solve the authentication.

At the end, the script should overwrite some values of the ``CrawlerConfiguration`` object (``cookies``, ``headers``)
so Wapiti can use the data (tokens, custom headers, cookies, etc) that were obtained.

The script uses the internal API of Wapiti, which may change between versions.

Here is an example of an auth script to log in on juice-shop:

```Python
import json
from http.cookiejar import Cookie
from typing import Optional

from wapitiCore.net import Request
from wapitiCore.net.classes import CrawlerConfiguration, FormCredential
from wapitiCore.net.crawler import AsyncCrawler


async def run(
    crawler_configuration: CrawlerConfiguration,
    form_credential: Optional[FormCredential],
    headless: str = "no",
):
    if form_credential is None:
        raise ValueError("Give the credentials with --form-user, --form-password and --form-url")

    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        # Forge the login request (--form-url is https://juice-shop.herokuapp.com/rest/user/login)
        request = Request(
            form_credential.url,
            method="POST",
            post_params=json.dumps({"email": form_credential.username, "password": form_credential.password}),
            enctype="application/json",
        )
        # Send it
        response = await crawler.async_send(request)
        data = response.json
        if not data:
            raise ValueError("Authentication failed")

        # Extract the token from the JSON response
        token = data["authentication"]["token"]

        # Create a cookie with the token found in JSON data
        cookie = Cookie(
            version=0,
            name="token",
            value=token,
            port=None,
            port_specified=False,
            domain="juice-shop.herokuapp.com",
            domain_specified=True,
            domain_initial_dot=False,
            path="/",
            path_specified=True,
            secure=False,
            expires=None,
            discard=True,
            comment=None,
            comment_url=None,
            rest={"HttpOnly": None},
            rfc2109=False,
        )
        # Set it on the current crawler
        crawler.cookie_jar.set_cookie(cookie)

        # Try it
        response = await crawler.async_get(Request("https://juice-shop.herokuapp.com/rest/user/whoami"))
        try:
            print(f'Login successful with user ID {response.json["user"]["id"]}')
        except (KeyError, TypeError) as exception:
            raise ValueError("Authentication failed") from exception

        # Overwrite cookies on crawler configuration so Wapiti can use them for scanning and attacks
        crawler_configuration.cookies = crawler.cookie_jar
```

Then launch Wapiti with:

```
wapiti -u https://juice-shop.herokuapp.com/ --form-script juice_shop.py \
    --form-user john@example.com --form-password 'letmein' \
    --form-url https://juice-shop.herokuapp.com/rest/user/login
```
