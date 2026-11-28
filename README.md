# httpgoose

HTTP for Goose: HTTP/1.1 and HTTP/2, with HTTPS through
[tlsgoose](https://github.com/SorinS/tlsgoose). The protocol code does no I/O: it parses and
writes byte strings, and the caller owns the sockets.

| Module | What |
|---|---|
| `http` | RFC 9110's syntax: tokens, field names and values, fields of a parsed message, status codes, building field sections |
| `http.h1` | RFC 9112: request and response heads, body framing (§6.3), the chunked coding (§7.1), writing messages |
| `http.url` | RFC 3986 URLs as Go's net/url reads them: parsing, resolving references (§5.2), percent-encoding, queries and forms, IP addresses, Punycode host names |
| `http.cookie` | RFC 6265 cookies: Set-Cookie as a user agent parses it, a jar that behaves as Go's net/http/cookiejar, publicsuffix.org's list (built in on request), curl's cookies.txt (an expiry past 9999-12-31 held there) |
| `http.auth` | RFC 9110 §11 challenges; Basic (RFC 7617), Bearer (RFC 6750), Digest (RFC 7616: MD5, SHA-256, SHA-512-256, -sess, auth and auth-int, userhash) |
| `http.flate` | gzip (RFC 1952, several members), zlib (RFC 1950) and raw DEFLATE (RFC 1951) decoding, fed as the body comes, with a limit on what it decodes (`inflate_feed`'s `limit`): the client's `read_body` decodes no more than `opt.max_body` into its output, failing with `ERR_TOO_LARGE` past it, so a small read cannot inflate a thousandfold first |
| `http.client` | The I/O: HTTP/2 by ALPN over TLS (Go's DefaultTransport offers it; `opt.http2`), or over TCP with prior knowledge (`opt.h2c`), its connections shared by the requests to one origin, another opened past the server's limit of streams (Go's way), streams refused or past a GOAWAY sent again on a new connection whatever the method (as Go); HTTP/1.1 otherwise; a pool of connections per origin (Go's idle limits), TLS through tlsgoose with a cache of sessions to resume (Go's LRU ClientSessionCache, 64 server names; on unless `opt.tls_sessions` is 0, as in curl, where Go's Transport resumes only when given a cache), timeouts, retrying a replayable request on a connection the server had closed, several responses open at once and read in any order (each with its connection's input and its own gzip decoder and deadline), bodies read whole or as a stream, and sent as they come (`begin_request`, `write_body`, `end_request`: Content-Length or chunks, Expect: 100-continue with Go's ExpectContinueTimeout, a final response before the body's end stopping the sending); HTTP proxies (absolute-form, CONNECT, an https proxy with TLS inside TLS) and SOCKS5 (RFC 1928/1929). Sockets from [netgoose](https://github.com/SorinS/netgoose), compiled only into programs that use it; IP addresses and Punycode are net's too (`net.ip`, `net.idna`) |
| `http.fetch` | The policy of Go's http.Client: redirects by Go's rules, the cookie jar, credentials (Basic at once or in answer to a 401; Digest, its challenge then answered again for the protection space with the next nc, RFC 7616 §3.4, where curl answers a new 401 each time; NTLMv2 with `AUTH_NTLM`, or after Digest with `AUTH_ANY` ([ntlmgoose](https://github.com/SorinS/ntlmgoose): `NTLM` or `Negotiate` with raw NTLMSSP, over HTTP/1.1, tls-server-end-point bindings); Bearer; a proxy's 407), HTTP_PROXY/HTTPS_PROXY/NO_PROXY by Go's rules, gzip decoded as it is read; `get`, `head`, `post`, `post_form`, `request`, `fetch`, and `fetch_stream` for a body read as it is sent (started again for a hop that sends it again if it can be, as Go's GetBody; else that hop's response is handed back, as Go does) |
| `http.hpack` | RFC 7541's header compression: a dynamic table of fixed size (4096 bytes), Huffman coding, a decoder of header blocks that refuses what the RFC has it refuse, and an encoder in Go's way |
| `http.h2` | RFC 9113 connections, server and client, without I/O: frames, settings, stream states, flow control (windows given back as the application uses the data), header blocks with CONTINUATION taken whole, and §8's rules for messages (pseudo-header fields, connection-specific fields, content-length against the DATA, Host and :authority); a server answers 431 past its header list limit and refuses streams past its limit. Of fixed size (some 27 KB a connection, 256 streams at once). Go's defaults: 250 streams, 1 MiB windows for a server |
| `http.conn1` | HTTP/1.1 connections, server and client: events for heads, body data and ends; requests answered in order; keep-alive and close; HEAD, 1xx, 204, 304; 100-continue; body limits (413) |

```goose
import http from "SorinS/httpgoose@v0.9.5";
import entropy from "SorinS/entropygoose@v0.9.5";   // http needs it; the root declares it
import net from "SorinS/netgoose@v0.9.5";
import bignum from "SorinS/bigmongoose@v0.9.5";
import asn1 from "SorinS/asn1goose@v0.9.5";
import x509 from "SorinS/x509goose@v0.9.5";
import tls from "SorinS/tlsgoose@v0.9.5";
import ntlm from "SorinS/ntlmgoose@v0.9.5";
import http.h1;

let lim = http::default_limits();
let h, n = http::parse_request(buf, lim);      // n > 0: the head's length; 0: need more; < 0: -status
if n > 0 && http::check_request(buf, h) == 0 {
    let fr, err = http::request_framing(buf, h);   // BODY_NONE, BODY_LENGTH (fr.length) or BODY_CHUNKED
    let method = buf[h.method.pos..h.method.end];
}
```

A parsed head holds positions in the caller's buffer, not copies, and
nothing in the package keeps a large buffer inside a struct.

A server connection, the caller keeping the bytes that arrive:

```goose
import http.conn1;

var c = http::server_conn(http::server_options());
let ev, h = http::server_read(c, buf, body, trailer, out);
// EV_REQUEST (h's spans point into buf), EV_BODY, EV_END, EV_NEED_MORE,
// EV_WAIT (answer this request first), EV_ERROR (out holds the answer),
// EV_CLOSED (nothing more is read: send out, then close)
// then drop ev.used bytes from buf; at EV_END:
http::server_respond(c, 200, fields, length, out);   // length -1: chunked
http::server_body(c, data, out);
http::server_end(c, trailer_fields, out);           // then http::closing(c)?
```

Every request is `EV_REQUEST`, `EV_BODY`..., `EV_END`; one without a body
is `EV_REQUEST` then `EV_END`, so a server answers at `EV_END`. (It may
answer at `EV_REQUEST` already when `http::request_complete(c)` says
there is no body; that request's `EV_END` is then not reported.) A
client's response without a body (to HEAD, 204, 304) is complete at
`EV_RESPONSE`, the connection then `client_idle` or `client_closed`.

A connection reads the next request only after the response to the one
before has ended, so pipelined requests are answered in order. It closes
after a response that ended before its request's body was read (so no
unread body is taken for a request), after HTTP/1.0 without keep-alive,
Connection: close from either side, and every error. Read after that, a
connection reports `EV_CLOSED`, not an error: an error is reported once,
as the event that closed it.

## Client certificates held elsewhere

A client certificate whose key is in a TPM or on a token is set with
`tls::set_client_certificate(c.tlscfg, chain)`, the chain alone, and the
key signs through a signer passed last to `get`, `head`, `post`,
`post_form`, `request`, `fetch`, `fetch_stream` (after it, the body's
block), `read_body`, `read_all` and `close_body` (x509's README describes
signers). goose-http's `--cert` and `--key` work this way: the key stays
out of the TLS configuration and signs through a signer, as a TPM's
would; interop.py checks it against a Python server that requires a
client certificate, with P-256 and RSA keys over TLS 1.3 and 1.2.

## Strictness

What this package writes is held to the same rules: a request or
response head is written only from fields as `add_field` makes them
(`fields_ok`), so a caller's `fields` text with a CR or LF inside a value,
a line without a name, or an empty line in it is refused (the client's
`ERR_REQUEST`) rather than sent as a field or a request of its own; the
proxy's CONNECT head is built the same way, User-Agent included.

Two parsers that read one byte stream as different messages are how
request smuggling works, so the parser takes one reading of each message
and refuses what could be read another way. Against Go's net/http server
(`scripts/h1_differential.py`, below) this package never takes a request
Go refuses and never frames a body differently. Where it refuses what Go
takes, each case is one of these rules:

| Refused | Answered | Why |
|---|---|---|
| A bare LF or bare CR ending a line | 400 | RFC 9112 §2.2 lets a recipient take a bare LF; a parser in front that does not would see other lines |
| A line folded onto the one before (obs-fold) | 400 | §5.2: reject or unfold; Go unfolds |
| Both Transfer-Encoding and Content-Length | 400 | §6.3 point 3: reject, or use Transfer-Encoding and close; Go does the second |
| Transfer-Encoding in an HTTP/1.0 request | 400 | §6.1: faulty framing; Go ignores the field and reads no body |
| CONNECT without Host | 400 | §3.2: every HTTP/1.1 request needs Host; Go exempts CONNECT |
| `*` as the target of a method other than OPTIONS | 400 | §3.2.4 |

And these, which Go refuses as well:

- Content-Length: digits only, with any number of leading zeros and at
  most 18 significant digits; repeated lines must be the same text; a
  list (`5, 5`) is refused (RFC 9110 §8.6 permits either).
- Transfer-Encoding: `chunked` alone, in one or more lines; an empty list
  element (`chunked,`) is refused although RFC 9110 §5.6.1.2 has recipients
  skip them, as a parser in front might not see chunked in it; chunked
  twice, or with parameters, is 400; other codings before chunked are 501
  (not decoded here).
- No whitespace between a field name and its colon (§5.1); field values
  without NUL, CR, LF or other controls; HTTP/1.1 requests with exactly one
  Host, of an authority's characters.
- Chunk sizes of at most 15 hex digits; chunk extensions and trailers
  parsed to their grammar, not skipped, within limits.

Limits (`http::Limits`): 64 KiB of head (431), 8 KiB of request line
(414), 128 field lines (431), 4 KiB of extensions on a chunk line, 16 KiB
of trailer.

## Requirements

`http.client` and `http.fetch` keep a client's parts (its pool, buffers,
TLS settings, cookie jar) in a `root struct`, which needs a compiler from
goose.git's master from 683ebc94 (v2026.3-154) on (v2026.3-252 is what
the tests ran with). The
parsers and the other modules need none of it, and no C.

## Tools

`tools/httpd.goose` (goose-httpd) serves static files over HTTP/1.1 and
HTTP/2, plain or HTTPS through tlsgoose (TLS 1.3 unless `--tls-max 1.2`
holds it to TLS 1.2; HTTP/2 by ALPN, or on TCP to a client that starts
with HTTP/2's preface; `--http1.1` for HTTP/1.1 alone), on
127.0.0.1 unless told otherwise, one Goose thread a connection (at most
`--max-conns` at once, 1024 unless told otherwise; the rest wait in the
listening socket's queue); GET and HEAD,
and POST /echo. Paths are percent-decoded once, refuse `..` segments and
NUL, and must resolve, symbolic links followed, inside the root.
`tools/http.goose` (goose-http) is a client on `http.fetch` with curl's
options, HTTP/2 over TLS unless `--http1.1`, and over TCP with
`--http2-prior-knowledge`: `-L`, `--max-redirs`, `-u` with `--basic`/`--digest`/`--anyauth`,
`--oauth2-bearer`, `-x` (http, https, socks5, socks5h) and `--noproxy`
(else the proxy environment variables, as curl reads them), `-b`/`-c`
cookie files, `--compressed`, `-I`, `-i`, `-o`, `-A`, `-e`, `--cacert`, `--cert` and `--key` (a client certificate, its key signing through a signer),
`-k`, `--tls-max`, `--connect-timeout`, `-m`, `--rate`, and `-T` to
upload a file or stdin as it is read (chunks for stdin; Expect:
100-continue over 1 MiB, `--expect100-timeout`), as curl does. It keeps a
connection for URLs of one origin, and TLS sessions to resume new ones.
`goose-httpd --late-ticket` sends a TLS 1.3 session ticket after each
response, when the connection is idle, for testing clients.

A connection's thread has the system's default native stack, 512 KB on
macOS and 1 MB on Windows (Linux's is 8 MB), and Goose gives no way to
ask for more. A TLS connection takes about 180 KB of it, most of that its
copy of the server's configuration (measured with clang's
`-fstack-usage`): certificate pools grow on Goose's data stacks, and
`tls::server_feed` builds no client configuration. Every connection gets a
copy of the same TLS configuration, so of its session ticket key, and a
ticket from one connection resumes on another.

```bash
goose build tools/httpd.goose && tools/goose-httpd --root site --port 8080 [--cert c.pem --key k.pem --tls-max 1.2]
goose build tools/http.goose && tools/goose-http [-L] [-X M] [-d DATA] [-H 'N: v'] [-i] [-u U:P] [-x PROXY] [-b F -c F] [--compressed] URL...
```

## Not yet

- goose-httpd is a file server for tests and examples, not one hardened
  for the open internet. An HTTP/2 connection holds at most 16 MiB of
  request bodies and unsent content (past it, requests get 503 without
  their file being read), and one that resets more than 1,000 streams
  gets GOAWAY with ENHANCE_YOUR_CALM (rapid reset, CVE-2023-44487); but
  files are read whole (up to 256 MiB) before they are sent, a request's
  head and body have no overall deadline (a byte every 29 s keeps a
  connection, and with it one of `--max-conns`), writes have no timeout,
  and nothing times out an unacknowledged SETTINGS.
- HTTP/2's server push (the client turns it off), priorities (RFC 9113
  deprecates them), extended CONNECT (RFC 8441, WebSockets over HTTP/2),
  and the Upgrade from HTTP/1.1 to h2c (RFC 9113 drops it too).
- HTTP/3.
- `Client` is a `root struct`, so it can't be returned from a function or
  kept inside another struct.

## Examples

In `examples/`, run from the repository's top as `goose examples/<name>.goose`
(or from that folder); each checks its own results.

- `urls.goose`: URLs: parsing, resolving links, query strings, escaping, request targets.
- `cookies.goose`: Set-Cookie, a cookie jar with the public suffix list, and curl's cookies.txt.
- `auth.goose`: WWW-Authenticate challenges, Digest answers, Basic and Bearer credentials.
- `hpack.goose`: HTTP/2 header compression: an encoder and decoder over three requests, and Huffman coding.
- `h1_messages.goose`: HTTP/1.1 messages as bytes: framing, chunked bodies with trailers, and smuggling refused.
- `h1_conn.goose`: an HTTP/1.1 client and server in memory over one keep-alive connection.
- `h2_conn.goose`: an HTTP/2 client and server in memory: two streams through a flow-control window, a trailer.
- `content_coding.goose`: gzip and deflate response bodies decoded as they arrive.
- `client.goose`: the everyday client calls: GET, HEAD, POST of JSON and a form, cookies, redirects: `URL`. Needs a live server; `run_tests.py` only type-checks it.
- `client_streams.goose`: a streamed upload, a download read in pieces, three requests at once: `URL [UPLOAD_URL]`. Needs a live server; `run_tests.py` only type-checks it.

## Tests

```bash
python3 scripts/run_tests.py [--native]        # test/*.goose at -O0, -O2, --debug (and natively)
python3 scripts/h1_differential.py [--seed N] [--random N] [-v]
python3 scripts/url_differential.py [--seed N] [--random N] [-v]
python3 scripts/flate_differential.py [--seed N] [--count N] [-v]
python3 scripts/gen_cookie_vectors.py      # Go's cookiejar tables -> test/vectors/cookiejar*.txt
python3 scripts/gen_proxy_vectors.py       # x/net's httpproxy tables -> test/vectors/proxy.txt
python3 scripts/hpack_differential.py [--seed N] [--conns N] [-v]
python3 scripts/h2spec.py [-v]             # h2spec against goose-httpd, TLS and h2c
python3 scripts/gen_hpack_tables.py        # x/net's hpack tables -> hpacktab.goose
python3 scripts/gen_hpack_vectors.py       # RFC 7541 Appendix C -> test/vectors/hpack_rfc.txt
```

`hpack_differential.py` has golang.org/x/net/http2/hpack make
connections of header blocks from random header lists, with changes of
the table size, some blocks changed at random; both decoders read each
block, and Go's decoder reads back what this encoder makes of every
list. Two of Go's departures are counted apart: it takes a size update
after a field while its table is empty (RFC 7541 §4.2 puts one at the
start of a block only), and refuses a second size update at a block's
start while its table is not empty, though §4.2 has an encoder send the
smallest size and then the new one (Go's encoder does).

`h2spec.py` runs h2spec, HTTP/2's conformance suite, against
goose-httpd over TLS 1.3 and over TCP: all of it passes but, over TCP,
the test of an invalid connection preface, which to a port that takes
HTTP/1.1 as well is a request of HTTP/1.1, answered with 400.

`url_differential.py` parses every string literal of Go's net/url tests,
RFC 3986 §5.4's examples and generated URLs with `http.url` and with Go's
url.Parse, resolves them against bases, and compares every part. They
agree except where Go departs from RFC 3986 §5.2.2, counted apart: a
reference with an empty authority (`//?q`), which Go cannot tell from none
and so keeps the base's host, and a base with an empty query (`x?`), whose
`?` Go drops.

`interop.py` runs goose-httpd against curl (OpenSSL's, for TLS 1.3),
Go's net/http client and Python's http.client, and goose-http against
Go's net/http server and a Python HTTP/1.0 server, each over TCP, TLS 1.2
and TLS 1.3, all on 127.0.0.1: files up to 1 MiB, HEAD, 301, 404, 405,
bodies of 0 to 1 MiB with lengths and chunked, Expect: 100-continue,
connection reuse, Connection: close, trailers, bodies to the close, ALPN
http/1.1, and raw bytes (pipelining, CL with TE, bare LF, a 64 KiB head).
goose-http by HTTP/2 against Go's server (over TLS 1.3, TLS 1.2 and h2c,
and with a limit of 2 streams and windows of 70,000 bytes: bodies,
uploads, trailers, HEAD, three requests on one connection, and the
client's policy: redirects, a 307's body, cookies, credentials, gzip),
against goose-httpd, against nghttpd with windows of 1 KiB a stream, and
inside a CONNECT tunnel and an https proxy's TLS; and the client's API
(tools/clientcheck.goose) with several responses open at once, over
HTTP/1.1 and HTTP/2: six streams on one connection read in turns, one
cancelled, more connections past a server's limit.
goose-httpd by HTTP/2, over TLS 1.3, TLS 1.2 and h2c: curl (1 MiB both ways,
HEAD, 20 requests in parallel on one connection), nghttp (10 streams of 1
MiB at once), h2load (2,000 requests over 4 connections, 25 streams
each) and Go's client (the same checks, and 40 streams at once).

Then the client's policy, through goose-http: Go's table of redirect
methods (TestClientRedirectTypes: six methods, five statuses, and whether
the body is sent again), redirect chains and limits, the fields dropped
on a redirect to another host, Referer; cookies against curl's (what is
sent, the cookies.txt written, curl's file read back); Basic, Bearer, a
URL's userinfo, and Digest (MD5, SHA-256, SHA-256-sess, SHA-512-256,
userhash, auth-int) against a Python server that curl --digest is run
against too; gzip whole, cut short and over TLS; a timeout; and proxies:
Go's forward proxy (absolute-form, CONNECT, one tunnel kept for three
requests, 407s, credentials, the proxy over TLS with TLS inside it), a
SOCKS5 server (by name, IPv6, RFC 1929's password), HTTP_PROXY,
HTTPS_PROXY, NO_PROXY, the loopback and CGI rules, and --noproxy. The
proxies reach a made-up host, origin.test, that only they resolve, which
shows the client sends the name.

`test/fetch.goose` checks proxy selection against golang.org/x/net's
httpproxy tables (scripts/gen_proxy_vectors.py runs them through that
package). Where this client parts from Go's on purpose: an http request
in a CGI program (REQUEST_METHOD set) goes directly where Go refuses it;
of two cookies with one path, both send the older first, curl the newer.

```bash
python3 scripts/interop.py [-k NAME]
```

`h1_differential.py` generates requests that vary what smuggling turns on
(the request line, Host, Content-Length and Transfer-Encoding names and
values, line endings, whitespace, duplicates, chunked bodies), and gives
the same bytes to `tools/h1verdict.goose` and to `tools/h1oracle`, Go's
`http.Server` on 127.0.0.1. It fails if the two ever frame a body
differently.
