# Threat model

The device is a made-up controller that turns an antenna. This page lists what
is worth protecting, who might attack it, and which requirement answers each
threat.

## What needs protecting

| Asset | Why it matters |
| --- | --- |
| Movement commands | A false command moves real equipment |
| Firmware | Whoever controls it controls everything else |
| Device and storage keys | They prove identity and protect stored files |
| User accounts | They decide who can do what |
| Security log | It is the only record of an attack |

## Who might attack

| Attacker | Can do |
| --- | --- |
| Network attacker | Read, change, repeat and drop traffic, and open connections |
| Insider | Log in with a real account that has limited rights |
| Thief | Hold the device, copy or edit its storage, open the case |

The attacker is assumed not to have the vendor's signing key, the storage
passphrase, or control of the running program.

## Where data crosses a boundary

```mermaid
flowchart LR
    client[Client] -- "local TCP port" --> server[Server]
    server --> channel[Encrypted channel]
    channel --> checks["Login, signature and role checks"]
    checks --> commands[Commands]
    commands --> storage[("Keys, settings, firmware, log")]
    switch[Tamper switch] --> storage
```

There are three ways in: the TCP port, the stored files and the case.

## Threats, sorted with STRIDE

| Type | Threat | Answered by |
| --- | --- | --- |
| Spoofing | Guess a password | SEC-01, SEC-02, SEC-03, SEC-04 |
| Spoofing | Use a stolen password without the user's key | SEC-08 |
| Spoofing | Take over a session left open | SEC-05 |
| Spoofing | Pretend to be the device | SEC-10 |
| Tampering | Change or repeat traffic | SEC-08, SEC-09 |
| Tampering | Install altered or old firmware | SEC-13, SEC-14 |
| Tampering | Edit stored settings | SEC-21 |
| Tampering | Put back an old copy of storage | SEC-23 (not met, F-09) |
| Repudiation | Deny an action, or edit the log to hide it | SEC-08, SEC-18 |
| Information disclosure | Listen to traffic | SEC-09 |
| Information disclosure | Take keys from storage or an opened case | SEC-16, SEC-17 |
| Denial of service | Send broken, huge or endless messages | SEC-12, SEC-20 |
| Denial of service | Cut power during an update | SEC-15 |
| Denial of service | Fill the storage with log entries | SEC-22 (not met, F-08) |
| Elevation of privilege | Use another role's commands | SEC-06 |
| Elevation of privilege | Keep access after being disabled | SEC-07 |
| All | Probe for weaknesses unnoticed | SEC-19 |
| Tampering | Send a value that moves the device unsafely | SEC-11 |

## Risks accepted on purpose

- **Locking someone out.** Anyone who knows a user name can lock that account
  for 5 minutes by failing 5 logins. Unlimited guessing would be worse.
- **The passphrase.** Whoever has it can open the key file. In a real product a
  secure hardware element does this job.
- **Keys in memory.** Python cannot promise that erased keys leave no copy.
- **Home-made channel.** It uses standard, reviewed building blocks, but nobody
  independent has reviewed how they are put together. A product should use TLS 1.3.
