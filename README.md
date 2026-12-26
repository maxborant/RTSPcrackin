# RTSPcrackin

A small tool to pull RTSP logins out of packet captures and crack the Digest
ones offline. It handles Basic auth and the normal RTSP Digest (RFC 2069, MD5).

There are two versions:

- **V1** (`RTSPcrackinV1/`) — parses captures by running `tcpdump -A` and reading its text output,
  so it needs `tcpdump` installed.
- **V2** (`RTSPcrackinV2/`) — a rewrite where the dump/parsing part was moved to
  [gopacket](https://github.com/gopacket/gopacket) (native pcap/pcapng + TCP
  reassembly).

Both dump credentials from a capture. Basic logins come out ready to use; for
Digest entries you can then run a wordlist against the captured challenge.

## Please read

Use this only on your own devices and captures, or where you have permission to
test. It comes with no warranty — use at your own risk.

## Requirements

- **V1**: `tcpdump` in `PATH` (Linux/Unix).
- **V2**: Go 1.25+ to build (the binary itself has no runtime dependencies).
- A wordlist for cracking (e.g. `rockyou.txt`).

## Build

V1:

```sh
cd RTSPcrackinV1
go build -o RTSPcrackinV1 .
```

V2:

```sh
cd RTSPcrackinV2
go build -o RTSPcrackinV2 .
```

## Usage

### Parse a capture (`--dump`)

`-d` is an output directory. Two files are created, named after the capture:

- `<capture>.dump` — parsed Digest entries
- `<capture>.basic` — parsed Basic logins

```sh
# V1 (needs tcpdump)
./RTSPcrackinV1 --dump -i capture.pcap -d ./out -p 554

# V2 (pcap/pcapng, no tcpdump)
./RTSPcrackinV2 --dump -i capture.pcap -d ./out -p 554
```

For example:

```sh
./RTSPcrackinV2 --dump -i capture.pcap -d ./out
# -> ./out/capture.dump
# -> ./out/capture.basic
```

### Crack Digest entries (`--crack`)

`-o` is an output directory. The result is named `<dump>.cracked`.

```sh
./RTSPcrackinV2 --crack -d ./out/capture.dump -w rockyou.txt -o ./cracked
# -> ./cracked/capture.cracked
```

Flags:

| Flag | Meaning |
|------|---------|
| `-d` | `--dump`: output directory; `--crack`: input dump file |
| `-i` | input capture for `--dump` |
| `-p` | RTSP port for `--dump` (default `554`) |
| `-w` | wordlist for `--crack` |
| `-o` | output directory for `--crack` |
| `-b` | wordlist read buffer in MB, `1`–`256` (default `32`) |

## Output formats

Digest dump (one captured login per line):

```
login"realm"method"uri"nonce"response
```

Basic dump:

```
rtsp://user:password@host/path
```

Cracked result:

```
rtsp://login:password@host/path
```

## About

V1 is an old project of mine. V2 is a rewrite of the dump module on gopacket,
done with AI.
