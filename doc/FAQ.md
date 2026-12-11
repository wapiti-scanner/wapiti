## Frequently Asked Questions ##

### What is Wapiti ? ###

Wapiti is a web-application / website vulnerability scanner written in Python3.  
It allows to automate the processing of finding web-based vulnerabilities.  
This is not an exploitation framework like Metasploit, it only does detection.

### How do I install Wapiti on my computer ? ###

Install it with pip, preferably in a virtual environment: `pip install wapiti3`.  
Details of installation can be found in the INSTALL.md file and on the [Installation](https://github.com/wapiti-scanner/wapiti/wiki/Installation) page of the wiki.

### What do I need to install Wapiti ? ###

Python 3.12, 3.13, 3.14 or 3.15.  
The headless crawler and the browser login options also need the Firefox build of Playwright, installed with `wapiti-install-headless-browser`.

### Is Wapiti still supported for Windows ###

Wapiti is developed and tested on Linux and macOS. On Microsoft Windows, the simplest way to run it is from inside a WSL environment.  
See this link for more information about WSL: https://learn.microsoft.com/en-us/windows/wsl/

### Can I modify and share the software code ? ###

Sure as long as you respect the GPLv2 license.

### How do I execute Wapiti ? ###

Wapiti is a console tool, so it must be launched from a terminal (Konsole or GnomeTerminal on Linux, etc)  
Installing Wapiti with pip puts the `wapiti` and `wapiti-getcookie` commands in your path (activate the virtual environment first if you used one).  
Then just type `wapiti -u http://target/`.

### Where can I get some help about options ? ###

The [wiki](https://github.com/wapiti-scanner/wapiti/wiki) explains the options with examples, from a first scan to authenticated scans.  
The manpage (Linux or HTML version) and `wapiti --help` list every option.  
If you are really lost, feel free to contact me.

### I have a warning about the ssl module not working ! ###

The `ssl` module requires the [sslscan](https://github.com/rbsec/sslscan) binary to be present in your PATH.  
Check if the software is available with your package manager.

### I have some UnicodeDecodeError as soon as I launch Wapiti ! ###

You must make sure your terminal support unicode characters.  
On Windows you can use the command `chcp 65001` to change the codepage before using Wapiti, or set the environment variable `PYTHONUTF8=1`.

### I found a bug. Where to report ? ###

Please create an issue on https://github.com/wapiti-scanner/wapiti/issues

### Can I help the project ? ###

Sure ! If you have Python3 skills I can give you some tasks to work on.

### I love Wapiti, how to support the project ? ###

Wapiti is a project made on my spare time. If you love the project, a little donation would be welcome :
http://sourceforge.net/donate/index.php?group_id=168625  

### I'm trying to hack a website, can you help me ? ###

Nope.

### Is the proxy option sure ? Will it leak my IP ? ###

The proxy option should work and act as expected. But humans make mistakes. I may have made some mistakes. You may make some mistakes.  
If you plan to hack a 3 letter agency I hope you know exactly what you are doing.

### I was trying to hack a website but Wapiti crashed. Can you help me ? ###

Sure, create an issue on the bug tracker.

### I'm a forensic expert working on a case where Wapiti is used, can you help me ? ###

Yes I can help you understand how Wapiti works and what are the files involved.

### I found some vulnerabilities in a web application using Wapiti, should I mention it ? ###

You don't have to, but it would be appreciated.

### Can I add some attack payloads easily ? ###

Yes, most of the payloads are stored in plain text, .ini or JSON files in the `wapitiCore/data/attacks` directory. You just have to add your own.

### Launched a Wapiti scan, it takes sooooooo muuuuuuuuch time ####

Yes it can happen if there is a lot of webpages and/or forms or urls with a lot of inputs.  
There is a lot of available options to reduce the amount of scanned pages or to limit the time of the scan (`--scope`, `-d`, `--max-links-per-page`, `--max-files-per-dir`, `--max-parameters`, `--max-scan-time`, `--max-attack-time`...).  
See the [Crawler limitations and request throttling](https://github.com/wapiti-scanner/wapiti/wiki/Crawler-Limitations-and-Request-Throttling) page of the wiki.

### Why should I use Wapiti and not another vulnerability scanner ? ###

First Wapiti is a free and open-source software, that's a huge difference with some other solutions.  
Wapiti also have the advantage to be usable as an automated task, for example for continuous testing of a web-application.

### Why should I use Wapiti and not SQLmap ? ###

Wapiti and SQLmap are complementary tools doing different things.  
For pentests I usually do a scan with Wapiti then exploit SQLi vulnerabilities with SQLmap.

### Is Wapiti effective ? Do you find vulnerabilities with it ? ###

Yes, it can find a lot. By default Wapiti doesn't run JavaScript, so it may miss URLs only requested through Ajax (XHR) or built by scripts.  
Use `--headless` to crawl with a headless Firefox that runs the scripts of the pages, or `--mitm-port` to browse the target yourself through the intercepting proxy of Wapiti (see the [Advanced crawling](https://github.com/wapiti-scanner/wapiti/wiki/Advanced-Crawling) page of the wiki).  
Don't hesitate to move to OWASP Zed Attack Proxy for in-depth pentesting.

### What about endpoints ? Can I set my own ? ###

An HTTP endpoint is used for some modules in order to see if the target is vulnerable.  
Such modules are for example SSRF and XXE. The endpoint is necessary to see if the target generates an external HTTP request.  
The log4shell module uses a DNS endpoint the same way.  
The default endpoints are hosted at wapiti3.ovh so your computer and the target must be able to contact them to check vulnerability results.  
You can set up your own endpoint, all required files can be found here : https://github.com/wapiti-scanner/wapiti/tree/master/endpoint  
Use `--endpoint` (or `--external-endpoint` and `--internal-endpoint`) and `--dns-endpoint` to give their addresses.  
See [doc/endpoints.md](endpoints.md) and the [Custom HTTP and DNS endpoints](https://github.com/wapiti-scanner/wapiti/wiki/Custom-HTTP-and-DNS-Endpoints-for-Attacks) page of the wiki.

### How do you test Wapiti ? ###

Internet is like a box of chocolates: You never know what you're gonna get.  
Broken webpages, malformed links, mixed standards for HTML/XML/XHTML, proprietary technologies, network or protocol issues...
So the only way to make sure Wapiti is Internet proof is to launch it on random targets.  
Don't take it personally, you are helping to make the Internet a safer place.  
The stability of the code is also checked with unittests to prevent regressions.  
Crash reports are also sent to the wapiti3.ovh website so I can try to fix bugs.

### Do you have a personal website ? Twitter ? ###

Yes you can follow me on Twitter @devl00p.  
My website is https://devl00p.github.io/  
I write some CTF walkthrough. Articles are in French though.
