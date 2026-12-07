## What are endpoints used by Wapiti?

Some attack modules of Wapiti will test if a server is vulnerable by trying to make it fetch a given URL under our control.

This is the case for the Server-Side Request Forgery (SSRF) module.

This module will inject the URL of the external endpoint in all parameters of found URLs and forms in the hope that a
vulnerable script will fetch the endpoint URL.

The endpoint PHP script will keep a trace of that request and once the SSRF module has finished, Wapiti will question the
endpoint (using the internal URL) to see if a vulnerable script actually fetched that URL.

## Differences between the external and internal endpoints and why you should set up your own

If you don't define your own endpoint URLs (with `--external-endpoint` and `--internal-endpoint`) then the default
endpoint will be `https://wapiti3.ovh/` for both options (use `--endpoint` to set both at once).

But you may prefer to set up your own endpoints for several reasons.

The first reason is privacy: even if I (as administrator of the `wapiti3.ovh` domain) don't take a look at collected
data it would be better for you to have full control over this.

The second reason is detection: as it is hardcoded inside the source code, intrusion detection systems may catch requests
to the `wapiti3.ovh` domain.

Finally, if you are doing an audit on a local network, the target may not be able to contact an external domain therefore
you will have to make the endpoint listen on an IP of that network. You may end up with having:

- External endpoint: http://192.168.1.85/ - this is the URL that the target will request
- Internal endpoint: http://127.0.0.1/ - this is the URL that Wapiti will request at the end of the attack to get results

The XXE module also uses the endpoints options. The whole process is described in the `doc/xxe_module.md` file.

## How to host your own HTTP endpoint

The endpoint scripts are in the `endpoint/` folder of this repository. Copy the folder, including its `.htaccess` file,
to the root of a web server running PHP, enable URL rewriting (`mod_rewrite` with `AllowOverride All` on Apache) and
make the `ssrf_data` and `xxe_data` folders writable by the web server.

`Dockerfile.endpoint` builds a ready-to-use Apache and PHP image:

```sh
docker build -t wapiti-endpoint -f Dockerfile.endpoint .
docker run -d -p 80:80 wapiti-endpoint
```

## What is the DNS endpoint?

The log4shell attack module uses a DNS endpoint to see if a scanned website is vulnerable to the popular log4j vulnerability.

The default endpoint used is dns.wapiti3.ovh which is a DNS server. Use `--dns-endpoint` to set another domain.

The module injects payloads such as `${jndi:dns://<dns endpoint>/<id>.l}`: a vulnerable Log4j makes the target send a
DNS query for `<id>.l` directly to the DNS server at that address. Wapiti then asks the same server for the `TXT` record
of `<id>.c`, and the answer `true` means the target sent the query.

To use your own DNS endpoint, the domain must resolve to the IP address of a DNS server behaving that way. That server
is not part of this repository.
