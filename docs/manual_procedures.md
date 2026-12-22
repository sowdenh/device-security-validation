# Manual test procedures

These two use standard security tools on your own computer. Fill in the result
tables as you go. Until then, count them as **not run**. The Nmap steps were
tried once on Linux to check that the expected results are right.

Only scan `127.0.0.1`, which is your own computer.

Start the device first, and leave it running:

```
.venv\Scripts\python demo.py --serve
```

## MP-01: Attack surface with Nmap

Covers SEC-18, SEC-19 and SEC-20. Needs [Nmap](https://nmap.org/download.html).

| Step | Do this | Expect |
| --- | --- | --- |
| 1 | `netstat -ano \| findstr :5050` | The `LISTENING` line shows `127.0.0.1:5050`, not `0.0.0.0:5050` |
| 2 | `nmap -p 5050 127.0.0.1` | Port 5050 is open |
| 3 | `nmap -sV -p 5050 127.0.0.1` | At most a guess with a question mark, such as `mmcc?`, because the protocol is private |
| 4 | Look at the device window | The probes from step 3 cause `ALERT` lines |
| 5 | Open `demo_storage/audit.log` | Entries such as `message too long` or `bad handshake` |

| Step | Result | Pass or fail | Date |
| --- | --- | --- | --- |
| 1 | | | |
| 2 | | | |
| 3 | | | |
| 4 | | | |
| 5 | | | |

## MP-02: Encryption with Wireshark

Covers SEC-09. Needs [Wireshark](https://www.wireshark.org/download.html) with
Npcap, which its Windows installer offers.

| Step | Do this | Expect |
| --- | --- | --- |
| 1 | Capture on "Adapter for loopback traffic capture" | Packets appear |
| 2 | Filter with `tcp.port == 5050` | One request and one reply each second |
| 3 | Right-click a packet, Follow, TCP Stream | Unreadable bytes |
| 4 | Search the stream for `set_azimuth` and `olivia` | Neither appears |
| 5 | Restart the device while capturing, then follow the new stream | Only `client_key`, `device_key` and `signature` are readable, and none is secret |

| Step | Result | Pass or fail | Date |
| --- | --- | --- | --- |
| 1 | | | |
| 2 | | | |
| 3 | | | |
| 4 | | | |
| 5 | | | |
