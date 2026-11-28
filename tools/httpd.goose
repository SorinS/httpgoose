// goose-httpd: an HTTP/1.1 and HTTP/2 server of static files, over TCP
// or TLS (tlsgoose), for trying the package against real clients.
//
//   goose-httpd --root DIR [--listen 127.0.0.1] [--port 8080]
//               [--cert chain.pem --key key.pem [--tls-max 1.2|1.3]]
//               [--http1.1] [--late-ticket] [--max-conns 1024]
//
// HTTP/2 is offered by ALPN ("h2" before "http/1.1") over TLS, and taken
// over TCP from a client that starts with its preface (prior knowledge,
// RFC 9113 §3.3); --http1.1 turns it off.
//
// GET and HEAD serve files under DIR (a directory's index.html); POST
// /echo answers with the request's body; anything else is 405. Paths are
// percent-decoded once, may not hold ".." segments or NUL, and must
// resolve, symbolic links followed, to a file inside DIR. Each connection
// is served by a thread of its own, at most --max-conns at once (see
// "Running connections"); one line a request goes to stderr.
// It listens on 127.0.0.1 unless told otherwise. --late-ticket (for
// tests) sends another TLS 1.3 session ticket a moment after each
// response, when the connection is idle.

import std;
import os;
import http from "..";
import entropy from "SorinS/entropygoose@v0.9.4";
import net from "SorinS/netgoose@v0.9.4";
import bignum from "SorinS/bigmongoose@v0.9.4";
import asn1 from "SorinS/asn1goose@v0.9.4";
import x509 from "SorinS/x509goose@v0.9.4";
import sys from "SorinS/osgoose@v0.9.4";
import tls from "SorinS/tlsgoose@v0.9.4";
import ntlm from "SorinS/ntlmgoose@v0.9.4";
import http.conn1;
import http.url;
import http.hpack;
import http.h2;
import tls.handshake;

let IDLE_MS: i32 = 30000;
let MAX_ROOT: i64 = 4096;
let MAX_FILE: i64 = 1 << 28;
// What one HTTP/2 connection may hold at once, its streams' request bodies
// and the content its peer's windows have not let out yet: past it, a
// request is answered 503 without its file being read. A client that
// opens its streams and never lets data out, or uploads to many, holds no
// more than this.
let MAX_H2_HELD: i64 = 1 << 24;
// Streams a client may reset on one connection: each reset after its
// HEADERS costs this side a request's work (Rapid Reset, CVE-2023-44487).
let MAX_H2_RESETS: i64 = 1000;
var late_ticket = false;
var http2 = true;

fn die(msg: const u8[:]) {
    write_stderr("goose-httpd: ");
    write_stderr(msg);
    write_stderr("\n");
    exit(2);
}

// 1 when fd has something to read (or is closed), 0 when timeout_ms
// passed first, -1 on an error.
fn wait_readable(fd: i64, timeout_ms: i32) -> i64 {
    let fds: i64[1] = [fd];
    let want: u8[1] = [net::WANT_READ];
    var ready: u8[1] = [0];
    let n = net::poll(fds, want, ready, timeout_ms);
    return if n > 0 { 1 } else if n == net::ERR_TIMEOUT { 0 } else { -1 };
}

// Reads what is there (up to 64 KB) into a builder: how many bytes, 0 at
// the end, < 0 on an error.
fn read_some(fd: i64, out: u8[>..]&) -> i64 {
    var buf: u8[65536] = [0; 65536];
    let n = net::read(fd, buf, 0);
    if n > 0 { out.append(buf[..n]); }
    return n;
}

fn pem_der(path: const u8[:], labels: const u8[:][:]) -> u8[>..] {
    var text: u8[>..] = [];
    if !read_file(path, text) { die("cannot read a PEM file"); }
    var out: u8[>..] = [];
    for label in labels {
        let ders, ok = asn1::pem_decode(text, label);
        for d in ders { out.append(d); }
        if out.len > 0 { return out; }
    }
    die("no PEM block of the expected kind");
    return out;
}

fn content_type(path: const u8[:]) -> const u8[:] {
    if ends_with(path, ".html") || ends_with(path, ".htm") { return "text/html; charset=utf-8"; }
    if ends_with(path, ".txt") { return "text/plain; charset=utf-8"; }
    if ends_with(path, ".css") { return "text/css"; }
    if ends_with(path, ".js") { return "text/javascript"; }
    if ends_with(path, ".json") { return "application/json"; }
    if ends_with(path, ".png") { return "image/png"; }
    if ends_with(path, ".jpg") || ends_with(path, ".jpeg") { return "image/jpeg"; }
    if ends_with(path, ".svg") { return "image/svg+xml"; }
    return "application/octet-stream";
}

// The request's path, percent-decoded, without its query: "" if it is no
// origin-form path, has a bad escape, a NUL, or a ".." segment.
fn decoded_path(target: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    if target.len == 0 || target[0] != '/' { return out; }
    var end = position(target, '?');
    if end < 0 { end = target.len; }
    let hash = position(target, '#');
    if hash >= 0 && hash < end { end = hash; }
    var i = 0;
    while i < end {
        let c = target[i];
        if c == '%' {
            if i + 2 >= end { out.clear(); return out; }
            let a = http::hex_value(target[i + 1]);
            let b = http::hex_value(target[i + 2]);
            if a < 0 || b < 0 { out.clear(); return out; }
            out.push((a * 16 + b) as! u8);
            i += 3;
        } else {
            out.push(c);
            i++;
        }
    }
    var bad = false;
    for c in out { if c == 0 || c == '\\' { bad = true; } }
    each_split(out, '/') { if it == ".." { bad = true; } };
    if bad { out.clear(); }
    return out;
}

struct Answer { status: i64, ctype: u8[..64], extra: u8[>..] }

// The file a GET or HEAD names, into `body`: 200, or 404 or 403.
fn file_answer(root: const u8[:], path: const u8[:], body: u8[>..]&) -> Answer {
    var a = Answer { status: 404, ctype: [], extra: [] };
    var full: u8[>..] = [];
    full.append(root);
    full.append(path);
    if is_dir(full) {
        if !ends_with(path, "/") {
            a.status = 301;
            // The decoded path, escaped again: as long as the request's,
            // and nothing in it ends the field.
            a.extra.append("Location: ");
            http::escape_to(a.extra, path, http::ENC_PATH);
            a.extra.append("/\r\n");
            return a;
        }
        full.append("index.html");
    }
    let real = sys::realpath(full);
    if real.len == 0 { return a; }
    // Inside the root: the root itself, then '/'.
    if real.len <= root.len || real[..root.len] != root || real[root.len] != '/' { a.status = 403; return a; }
    if !file_exists(real) { return a; }
    if !read_file(real, body) { a.status = 403; return a; }
    if body.len > MAX_FILE { body.clear(); a.status = 403; return a; }
    a.status = 200;
    a.ctype.append(content_type(real));
    return a;
}

// Sends `plain` (HTTP bytes) through TLS if there is a connection, then
// all of it to the socket. False if the socket failed.
fn flush(fd: i64, on_tls: bool, tc: tls::Conn&, plain: u8[>..]&, wire: u8[>..]&) -> bool {
    if plain.len > 0 {
        if on_tls { tls::send(tc, plain, wire); } else { wire.append(plain); }
        plain.clear();
    }
    if wire.len > 0 {
        if net::write(fd, wire, 0) < 0 { return false; }
        wire.clear();
    }
    return true;
}

// Shut down writing, read what the peer still sends until it closes or a
// second passes, and close: closing with data unread would send a reset
// that can overtake the last response.
fn linger_close(fd: i64) {
    net::shutdown(fd, net::SHUT_WRITE);
    var sink: u8[>..] = [];
    for k in 20 {
        if wait_readable(fd, 100) <= 0 { continue; }
        sink.clear();
        if read_some(fd, sink) <= 0 { break; }
    }
    net::close(fd);
}

fn log(method: const u8[:], target: const u8[:], status: i64, n: i64) {
    var l: u8[>..] = [];
    l.append(method);
    l.push(' ');
    l.append(target);
    l.push(' ');
    format(l, status);
    l.push(' ');
    format(l, n);
    l.push('\n');
    write_stderr(l);
}

fn serve(fd: i64, root: const u8[:], on_tls: bool, scfg: const tls::ServerConfig&) {
    var tc = tls::server(scfg);
    var hc = http::server_conn(http::server_options());
    var raw: u8[>..] = [];
    var buf: u8[>..] = [];
    var plain: u8[>..] = [];
    var wire: u8[>..] = [];
    var body: u8[>..] = [];
    var trailer: u8[>..] = [];
    var method: u8[>..] = [];
    var target: u8[>..] = [];
    var first = true;               // nothing of HTTP/1.1 has been read yet
    loop {
        if wait_readable(fd, IDLE_MS) <= 0 { break; }
        raw.clear();
        if read_some(fd, raw) <= 0 { break; }
        // After the client's close_notify nothing more can be sent (and
        // TLS 1.2 discards what is pending), so a request that came with it
        // goes unanswered; the alert or our close_notify goes out as is.
        if on_tls {
            let r = tls::server_feed(tc, scfg, raw, wire, buf);
            if r != 0 || tls::closed(tc) { flush(fd, false, tc, plain, wire); break; }
            if tls::connected(tc) && tc.alpn[..] == "h2" {
                if !flush(fd, false, tc, plain, wire) { break; }
                serve_h2(fd, root, true, tc, scfg, buf);
                return;
            }
        } else {
            buf.append(raw);
            // A client that starts with HTTP/2's preface (prior knowledge).
            let n = if buf.len < http::H2_PREFACE.len { buf.len } else { http::H2_PREFACE.len };
            if http2 && first && buf[..n] == http::H2_PREFACE[..n] {
                if n < http::H2_PREFACE.len { continue; }
                serve_h2(fd, root, false, tc, scfg, buf);
                return;
            }
            first = false;
        }
        var stop = false;
        loop {
            let ev, h = http::server_read(hc, buf, body, trailer, plain);
            if ev.kind == http::EV_REQUEST {
                method.clear();
                method.append(buf[h.method.pos..h.method.end]);
                target.clear();
                target.append(buf[h.target.pos..h.target.end]);
                body.clear();
                trailer.clear();
                if ev.continue_expected { http::server_continue(hc, plain); }
            }
            if ev.kind == http::EV_ERROR {
                log("-", "-", ev.status, 0);
                stop = true;
            }
            var rest: u8[>..] = [];
            rest.append(buf[ev.used..]);
            buf.clear();
            buf.append(rest);
            if (ev.kind == http::EV_REQUEST || ev.kind == http::EV_END) && http::request_complete(hc) {
                answer(hc, root, method, target, body, plain);
                if http::closing(hc) { stop = true; }
            }
            if stop || ev.kind == http::EV_NEED_MORE || ev.kind == http::EV_WAIT || ev.kind == http::EV_ERROR ||
               ev.kind == http::EV_CLOSED { break; }
        }
        if !flush(fd, on_tls, tc, plain, wire) { break; }
        if late_ticket && on_tls && !stop && !http::closing(hc) && tls::version(tc) == tls::VERSION_TLS13 {
            // After the client has had time to read the response.
            wait_readable(fd, 200);
            if tls::send_session_ticket(tc, scfg, wire) && !flush(fd, false, tc, plain, wire) { break; }
        }
        if stop || http::closing(hc) {
            if on_tls { tls::close(tc, wire); flush(fd, false, tc, plain, wire); }
            break;
        }
    }
    linger_close(fd);
}

// --- HTTP/2 -----------------------------------------------------------------

// What the server keeps of each stream, as records in one buffer: u32
// stream, u8 kind, u32 length, the bytes. Kinds: the request's method,
// its target, its body, and the response's content still to send.
let K_METHOD: u8 = 1;
let K_TARGET: u8 = 2;
let K_BODY: u8 = 3;
let K_PENDING: u8 = 4;

fn rec_find(a: const u8[:], sid: i64, kind: u8) -> i64, i64 {
    var p = 0;
    while p + 9 <= a.len {
        let n = http::get_u32(a, p + 5);
        if http::get_u32(a, p) == sid && a[p + 4] == kind { return p + 9, n; }
        p += 9 + n;
    }
    return -1, 0;
}

fn rec_put(a: u8[>..]&, sid: i64, kind: u8, data: const u8[:]) {
    let at, n = rec_find(a, sid, kind);
    if at < 0 {
        http::put_u32(a, sid);
        a.push(kind);
        http::put_u32(a, data.len);
        a.append(data);
        return;
    }
    // Grown in place: the rest moves up.
    var rest: u8[>..] = [];
    rest.append(a[at + n..]);
    a.resize(at + n);
    a.append(data);
    a.append(rest);
    let total = n + data.len;
    for k in 4 { a[at - 4 + k] = ((total >> ((3 - k) * 8)) & 0xff) as! u8; }
}

// Drops stream sid's records (all kinds, or one).
fn rec_drop(a: u8[>..]&, sid: i64, kind: u8) {
    var keep: u8[>..] = [];
    var p = 0;
    while p + 9 <= a.len {
        let n = http::get_u32(a, p + 5);
        if !(http::get_u32(a, p) == sid && (kind == 0 || a[p + 4] == kind)) { keep.append(a[p..p + 9 + n]); }
        p += 9 + n;
    }
    a.clear();
    a.append(keep);
}

// Sends what the windows allow of stream sid's pending content.
fn h2_push_pending(c: http::H2Conn&, recs: u8[>..]&, sid: i64, out: u8[>..]&) {
    let at, n = rec_find(recs, sid, K_PENDING);
    if at < 0 { return; }
    var data: u8[>..] = [];
    data.append(recs[at..at + n]);
    let sent = http::h2_data(c, sid, data, true, out);
    rec_drop(recs, sid, K_PENDING);
    if sent >= 0 && sent < data.len { rec_put(recs, sid, K_PENDING, data[sent..]); }
}

fn h2_answer(c: http::H2Conn&, recs: u8[>..]&, root: const u8[:], sid: i64, out: u8[>..]&) {
    let ma, mn = rec_find(recs, sid, K_METHOD);
    let ta, tn = rec_find(recs, sid, K_TARGET);
    let ba, bn = rec_find(recs, sid, K_BODY);
    var method: u8[>..] = [];
    var target: u8[>..] = [];
    var body: u8[>..] = [];
    if ma >= 0 { method.append(recs[ma..ma + mn]); }
    if ta >= 0 { target.append(recs[ta..ta + tn]); }
    if ba >= 0 { body.append(recs[ba..ba + bn]); }
    rec_drop(recs, sid, 0);
    var f: u8[>..] = [];
    var data: u8[>..] = [];
    if recs.len >= MAX_H2_HELD {
        f.append("Server: goose-httpd\r\nRetry-After: 1\r\n");
        http::add_content_length(f, 0);
        http::h2_respond(c, sid, 503, f, true, out);
        log(method, target, 503, 0);
        return;
    }
    var status = make_answer(root, method, target, body, f, data);
    if recs.len + data.len > MAX_H2_HELD {
        f.clear();
        data.clear();
        f.append("Server: goose-httpd\r\nRetry-After: 1\r\n");
        status = 503;
    }
    http::add_content_length(f, data.len);
    let head = method[..] == "HEAD";
    http::h2_respond(c, sid, status, f, head || data.len == 0, out);
    if !head && data.len > 0 {
        rec_put(recs, sid, K_PENDING, data);
        h2_push_pending(c, recs, sid, out);
    }
    log(method, target, status, data.len);
}

// An HTTP/2 connection, `buf` holding what came after the TLS handshake
// (or the preface on TCP).
fn serve_h2(fd: i64, root: const u8[:], on_tls: bool, tc: tls::Conn&, scfg: const tls::ServerConfig&, buf0: const u8[:]) {
    var c = http::h2_conn(http::h2_server_options());
    let max_body = http::server_options().max_body;
    var buf: u8[>..] = [];
    buf.append(buf0);
    var raw: u8[>..] = [];
    var plain: u8[>..] = [];
    var wire: u8[>..] = [];
    var fields: u8[>..] = [];
    var body: u8[>..] = [];
    var recs: u8[>..] = [];
    var resets = 0;
    http::h2_start(c, plain);
    var done = false;
    while !done {
        // Every event the buffer holds.
        loop {
            body.clear();
            let ev = http::h2_read(c, buf, fields, body, plain);
            var rest: u8[>..] = [];
            rest.append(buf[ev.used..]);
            buf.clear();
            buf.append(rest);
            if ev.kind == http::EV2_NEED_MORE { break; }
            if ev.kind == http::EV2_ERROR { done = true; break; }
            if ev.kind == http::EV2_HEADERS && !ev.trailers {
                let m, hm = http::h2_field(fields, ":method");
                let t, ht = http::h2_field(fields, ":path");
                rec_put(recs, ev.stream, K_METHOD, m);
                let au, ha = http::h2_field(fields, ":authority");
                rec_put(recs, ev.stream, K_TARGET, if ht { t } else { au });
                if ev.end_stream { h2_answer(c, recs, root, ev.stream, plain); }
            } else if ev.kind == http::EV2_HEADERS {
                if ev.end_stream { h2_answer(c, recs, root, ev.stream, plain); }
            } else if ev.kind == http::EV2_DATA {
                let ba, bn = rec_find(recs, ev.stream, K_BODY);
                if bn + body.len > max_body || recs.len + body.len > MAX_H2_HELD {
                    rec_drop(recs, ev.stream, 0);
                    var f: u8[>..] = [];
                    f.append("Server: goose-httpd\r\n");
                    http::add_content_length(f, 0);
                    http::h2_respond(c, ev.stream, 413, f, true, plain);
                    http::h2_reset(c, ev.stream, http::E2_NO_ERROR, plain);
                    log("-", "-", 413, 0);
                } else {
                    rec_put(recs, ev.stream, K_BODY, body);
                    http::h2_consumed(c, ev.stream, body.len, plain);
                    if ev.end_stream { h2_answer(c, recs, root, ev.stream, plain); }
                }
            } else if ev.kind == http::EV2_RESET {
                rec_drop(recs, ev.stream, 0);
                resets++;
                if resets > MAX_H2_RESETS {
                    let e = http::h2_fail(c, http::E2_ENHANCE_YOUR_CALM, plain);
                    done = true;
                    break;
                }
            } else if ev.kind == http::EV2_WINDOW {
                // Every stream with content waiting.
                var sids: i64[>..] = [];
                var p = 0;
                while p + 9 <= recs.len {
                    let n = http::get_u32(recs, p + 5);
                    if recs[p + 4] == K_PENDING { sids.push(http::get_u32(recs, p)); }
                    p += 9 + n;
                }
                for sid in sids { h2_push_pending(c, recs, sid, plain); }
            } else if ev.kind == http::EV2_GOAWAY {
                if c.active == 0 { done = true; }
            }
        }
        if !flush(fd, on_tls, tc, plain, wire) { break; }
        if done || http::h2_closed(c) { break; }
        if wait_readable(fd, IDLE_MS) <= 0 {
            http::h2_goaway(c, plain);
            flush(fd, on_tls, tc, plain, wire);
            break;
        }
        raw.clear();
        if read_some(fd, raw) <= 0 { break; }
        if on_tls {
            let r = tls::server_feed(tc, scfg, raw, wire, buf);
            if r != 0 || tls::closed(tc) { flush(fd, false, tc, plain, wire); break; }
        } else {
            buf.append(raw);
        }
    }
    if on_tls { tls::close(tc, wire); flush(fd, false, tc, plain, wire); }
    linger_close(fd);
}

fn answer(hc: http::ServerConn&, root: const u8[:], method: const u8[:], target: const u8[:], body: const u8[:], out: u8[>..]&) {
    var f: u8[>..] = [];
    var data: u8[>..] = [];
    let status = make_answer(root, method, target, body, f, data);
    http::server_respond(hc, status, f, data.len, out);
    if method != "HEAD" { http::server_body(hc, data, out); }
    http::server_end(hc, "", out);
    log(method, target, status, data.len);
}

// The answer to a request: its status, fields and content.
fn make_answer(root: const u8[:], method: const u8[:], target: const u8[:], body: const u8[:], f: u8[>..]&, data: u8[>..]&) -> i64 {
    f.append("Server: goose-httpd\r\n");
    var status: i64 = 405;
    if method == "POST" && (target == "/echo" || starts_with(target, "/echo?")) {
        status = 200;
        http::add_field(f, "Content-Type", "application/octet-stream");
        data.append(body);
    } else if method == "GET" || method == "HEAD" {
        let path = decoded_path(target);
        if path.len == 0 {
            status = 400;
        } else {
            let a = file_answer(root, path, data);
            status = a.status;
            if a.ctype.len > 0 { http::add_field(f, "Content-Type", a.ctype); }
            f.append(a.extra);
        }
    } else {
        f.append("Allow: GET, HEAD, POST\r\n");
    }
    if status != 200 {
        data.clear();
        data.append(http::reason_phrase(status));
        data.append("\n");
        http::add_field(f, "Content-Type", "text/plain; charset=utf-8");
    }
    return status;
}

// --- Running connections ----------------------------------------------------
//
// serve() handles one connection from accept to close, and blocks only in
// net (wait_readable's poll, read, write). What knows that connections run
// at once is this section. Each runs on a Goose thread (spec §11.2), a
// contained one, so an abort ends that connection only, as a process of
// its own did. With coroutines, conn_worker becomes a coroutine's body,
// run_conn starts one, the slots and the reaper become the scheduler's
// count, and net's waits yield instead of blocking: serve() and what it
// calls stay as they are.
//
// A thread shares no memory: its arguments are copied in, and so is every
// global it uses (late_ticket, http2), as they are when it starts. Every
// connection gets the same TLS configuration, so its session ticket key,
// and a ticket from one connection resumes on another.

// What every connection is given beside its socket.
struct Site { root: u8[..4096], on_tls: bool }

// A free place for a connection: main takes one before it accepts, and a
// connection gives it back when it ends (the reaper, when it aborted).
struct Slot { free: bool }

// A connection's thread, for the reaper.
struct Running { id: i64, fd: i64 }

thread_fn conn_worker(fd: i64, site: Site, scfg: tls::ServerConfig) {
    serve(fd, site.root, site.on_tls, scfg);
    qput(Slot { free: true });
}

// Waits for each connection's thread in turn. One that aborted left its
// socket open and its slot taken: close it, give the slot back, and log
// why. One that returned did both itself.
thread_fn reaper() {
    loop {
        let r = qget<Running>();
        var msg: u8[>..] = [];
        if !thread_wait(r.id, msg) {
            net::close(r.fd);
            qput(Slot { free: true });
            var line: u8[>..] = [];
            line.append("goose-httpd: a connection ended in an abort: ");
            line.append(msg);
            line.push('\n');
            write_stderr(line);
        }
    }
}

// Serves fd on a thread of its own.
fn run_conn(fd: i64, site: const Site&, scfg: const tls::ServerConfig&) {
    let id = thread_spawn_contained(conn_worker, fd, site, copy(scfg));
    qput(Running { id: id, fd: fd });
}

// Accepts connections on lfd and runs each, at most max_conns at once; a
// connection past them waits in the listening socket's queue.
fn accept_loop(lfd: i64, max_conns: i64, site: const Site&, scfg: const tls::ServerConfig&) {
    for k in max_conns { qput(Slot { free: true }); }
    thread_spawn(reaper);
    loop {
        let slot = qget<Slot>();
        let fd = net::accept(lfd, 0);
        if fd < 0 { qput(slot); continue; }
        run_conn(fd, site, scfg);
    }
}

fn main() {
    let a = args();
    var root: u8[>..] = [];
    var listen: u8[>..] = [];
    listen.append("127.0.0.1");
    var port: i64 = 8080;
    var cert: u8[>..] = [];
    var key: u8[>..] = [];
    var tls_max: u8[>..] = [];
    tls_max.append("1.3");
    var max_conns: i64 = 1024;
    var i = 1;
    while i < a.len {
        if a[i] == "--late-ticket" { late_ticket = true; i++; continue; }
        if a[i] == "--http1.1" { http2 = false; i++; continue; }
        if i + 1 >= a.len { die("each option takes a value"); }
        let v = a[i + 1];
        if a[i] == "--root" { root.append(v); }
        else if a[i] == "--listen" { listen.clear(); listen.append(v); }
        else if a[i] == "--port" {
            let n, ok = parse_int(v);
            if !ok || n < 0 || n > 65535 { die("bad --port"); }
            port = n;
        }
        else if a[i] == "--cert" { cert.append(v); }
        else if a[i] == "--key" { key.append(v); }
        else if a[i] == "--tls-max" { tls_max.clear(); tls_max.append(v); }
        else if a[i] == "--max-conns" {
            let n, ok = parse_int(v);
            if !ok || n < 1 || n > 100000 { die("bad --max-conns"); }
            max_conns = n;
        }
        else { die("usage: goose-httpd --root DIR [--listen ADDR] [--port N] [--cert chain.pem --key key.pem [--tls-max 1.2|1.3]] [--http1.1] [--late-ticket] [--max-conns N]"); }
        i += 2;
    }
    if root.len == 0 { die("--root is required"); }
    let real_root = sys::realpath(root);
    if real_root.len == 0 || !is_dir(real_root) { die("--root is no directory"); }
    if real_root.len > MAX_ROOT { die("--root's path is too long"); }
    let on_tls = cert.len > 0;
    var chain: u8[>..] = [];
    var key_der: u8[>..] = [];
    if on_tls {
        if key.len == 0 { die("--cert needs --key"); }
        chain = pem_der(cert, ["CERTIFICATE"]);
        key_der = pem_der(key, ["PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY"]);
    }
    var scfg, ok = tls::server_config(chain, key_der);
    if on_tls && !ok { die("the certificate and key do not load"); }
    if tls_max == "1.2" { scfg.max_version = tls::VERSION_TLS12; }
    else if tls_max != "1.3" { die("--tls-max is 1.2 or 1.3"); }
    if http2 { tls::add_alpn(scfg.alpn, "h2"); }
    tls::add_alpn(scfg.alpn, "http/1.1");
    let lfd = net::listen(listen, port);
    if lfd < 0 { die("cannot listen"); }
    var line: u8[>..] = [];
    line.append("goose-httpd: listening on ");
    line.append(listen);
    line.push(':');
    format(line, net::local_port(lfd));
    line.append(if on_tls { " (TLS)\n" } else { "\n" });
    write_stderr(line);
    var site = Site { root: [], on_tls: on_tls };
    site.root.append(real_root);
    accept_loop(lfd, max_conns, site, scfg);
}
