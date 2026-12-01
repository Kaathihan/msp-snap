# MSP-Snap Endpoint Diagnostic Report [PASS]

- **Host:** `ENDPOINT-MBP-01.local`
- **Captured (UTC):** `2026-12-01T19:42:55.113708+00:00`
- **OS:** `Darwin 27.2.0` (`arm64`)
- **Uptime:** `2d 3h 53m`
- **IP Redaction:** `Enabled`
- **Check Summary:** 3 passed, 0 warnings, 0 failures

## Network & Routing

- **Default Gateway:** `192.168.x.x` (via `en0`)
- **DNS Servers:** `192.168.x.x`

| Interface | Status | MAC | Addresses |
| :--- | :--- | :--- | :--- |
| `lo0` | up | `-` | `127.0.0.1, ::1, fe80::1` |
| `en0` | active | `02:00:00:00:00:00` | `fe80::8ee:1a23:4b5d:7f95, 192.168.x.x` |
| `awdl0` | active | `02:00:00:00:00:00` | `fe80::840e:3dff:fee4:3218` |
| `llw0` | up | `02:00:00:00:00:00` | `fe80::840e:3dff:fee4:3218` |
| `utun0` | up | `-` | `fe80::3593:62d9:e859:bb5` |
| `utun1` | up | `-` | `fe80::7cb8:e005:d01b:88a5` |
| `utun2` | up | `-` | `fe80::6737:e959:75ac:6838` |
| `utun3` | up | `-` | `fe80::ce81:b1c:bd2c:69e` |
| `nan0` | inactive | `02:00:00:00:00:00` | `fe80::cc2b:e9ff:feab:fcd8` |
| `utun4` | up | `-` | `fe80::5afb:de86:9cc7:c318` |
| `utun5` | up | `-` | `fe80::5218:423:e938:de6d` |

## DNS Resolution (System vs DoH)

| Host | Status | System DNS | DoH | System Latency | DoH Latency |
| :--- | :--- | :--- | :--- | ---: | ---: |
| `example.com` | **OK** | `104.20.23.154, 172.66.147.243` | `104.20.23.154, 172.66.147.243` | 19.0 ms | 49.3 ms |

## TLS Certificate Health

| Host | Status | Issuer | Days Left | Protocol | Cipher |
| :--- | :--- | :--- | ---: | :--- | :--- |
| `example.com` | **OK** | `Cloudflare TLS Issuing ECC CA 3` | 83 | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` |

## Proxy & Environment

- **HTTP_PROXY:** `unset`
- **HTTPS_PROXY:** `unset`
- **ALL_PROXY:** `unset`
- **NO_PROXY:** `unset`
- **OS System Proxy:** `None`

## Top Processes (CPU / Memory)

| PID | Process | User | CPU % | Mem % | RSS (MB) |
| ---: | :--- | :--- | ---: | ---: | ---: |
| 99403 | `Python` | `msp-user` | 29.5% | 0.2% | 28.2 |
| 608 | `WindowServer` | `_windowserver` | 22.9% | 0.5% | 86.4 |
| 99186 | `Antigravity Helper` | `msp-user` | 10.6% | 0.6% | 100.4 |
| 99196 | `language_server` | `msp-user` | 5.4% | 2.9% | 469.5 |
| 99205 | `Antigravity Helper (Renderer)` | `msp-user` | 3.9% | 2.2% | 355.4 |
| 2332 | `Google Chrome` | `msp-user` | 2.4% | 2.5% | 409.6 |
| 79114 | `Google Chrome Helper (Aperitif Renderer)` | `msp-user` | 2.3% | 3.6% | 585.0 |
| 99400 | `zsh` | `msp-user` | 1.7% | 0.0% | 2.7 |

## Recent Critical System Errors

- `[2026-12-01 14:37:57.333]` **Antigravity** (fault): Helper[99149:200c8c] [com.apple.runtime-issues:Security] __delegate_identifier__:Performance Diagnostics__:::____message__:This method should not be called on the main thread as it may lead to UI unresponsiveness.
- `[2026-12-01 14:37:57.333]` **Antigravity** (fault): Helper[99149:200c8c] [com.apple.runtime-issues:Security] __delegate_identifier__:Performance Diagnostics__:::____message__:This method should not be called on the main thread as it may lead to UI unresponsiveness.
- `[2026-12-01 14:37:57.333]` **Antigravity** (fault): Helper[99149:200c8c] [com.apple.runtime-issues:Security] __delegate_identifier__:Performance Diagnostics__:::____message__:This method should not be called on the main thread as it may lead to UI unresponsiveness.
- `[2026-12-01 14:37:57.333]` **Antigravity** (fault): Helper[99149:200c8c] [com.apple.runtime-issues:Security] __delegate_identifier__:Performance Diagnostics__:::____message__:This method should not be called on the main thread as it may lead to UI unresponsiveness.
- `[2026-12-01 14:37:57.334]` **Antigravity** (fault): Helper[99149:200c8c] [com.apple.runtime-issues:Security] __delegate_identifier__:Performance Diagnostics__:::____message__:This method should not be called on the main thread as it may lead to UI unresponsiveness.
- `[2026-12-01 14:37:57.334]` **Antigravity** (fault): Helper[99149:200c8c] [com.apple.runtime-issues:Security] __delegate_identifier__:Performance Diagnostics__:::____message__:This method should not be called on the main thread as it may lead to UI unresponsiveness.
- `[2026-12-01 14:37:57.334]` **Antigravity** (fault): Helper[99149:200c8c] [com.apple.runtime-issues:Security] __delegate_identifier__:Performance Diagnostics__:::____message__:This method should not be called on the main thread as it may lead to UI unresponsiveness.
- `[2026-12-01 14:37:57.334]` **Antigravity** (fault): Helper[99149:200c8c] [com.apple.runtime-issues:Security] __delegate_identifier__:Performance Diagnostics__:::____message__:This method should not be called on the main thread as it may lead to UI unresponsiveness.
- `[2026-12-01 14:37:57.334]` **Antigravity** (fault): Helper[99149:200c8c] [com.apple.runtime-issues:Security] __delegate_identifier__:Performance Diagnostics__:::____message__:This method should not be called on the main thread as it may lead to UI unresponsiveness.
- `[2026-12-01 14:37:57.334]` **Antigravity** (fault): Helper[99149:200c8c] [com.apple.runtime-issues:Security] __delegate_identifier__:Performance Diagnostics__:::____message__:This method should not be called on the main thread as it may lead to UI unresponsiveness.
