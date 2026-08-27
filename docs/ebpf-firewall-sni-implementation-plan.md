# NetCenter Next-Gen Firewall: eBPF Socket-Hook & L7-SNI Inspection Plan

## 1. Executive Summary & Problem Statement

### 1.1 Ausgangslage & Motivation
Die bisherige Firewall-Architektur in NetCenter basiert auf periodischer, synchroner DNS-Vorabauflösung (`getaddrinfo`) im Userspace und statischen `nftables`-IP-Regeln. In modernen Netzen versagt dieser Ansatz durch CDN-Anycast-IP-Rotation, 30s-TTLs und synchrone Startup-Timeouts.

### 1.2 Zielsetzung
Realisierung einer **robusten, latenzfreien L3/L4/L7-Firewall** auf Basis von **eBPF (Extended Berkeley Packet Filter)** unter Berücksichtigung moderner Web-Standards (TLS 1.3, Post-Quantum Key Exchanges, QUIC, ECH und Cgroup-v2-Isolation).

---

## 2. Architectural Decision Records (ADR) für kritische Randfälle

### ADR-1: QUIC / HTTP-3 (UDP/443) Handling
* **Problem:** QUIC (RFC 9000) verschlüsselt Transport- und TLS-Payloads über UDP/443 ab dem ersten Datenpaket. Ein lesbares SNI wie bei TCP-TLS existiert für passive Filter nicht. Ohne Gegenmaßnahme umgehen Chrome und Firefox jede Domain-Regel via QUIC.
* **Entscheidung:** **Erzwungener Fallback auf TCP-TLS.**
  - Sobald für ein Ziel (App oder Global) aktive Domain-Regeln existieren, blockiert eBPF an `cgroup/connect4` / `cgroup/connect6` ausgehenden UDP-Traffic auf Port 443 (`QUIC`).
  - **RFC 9000 Konformität:** Browser bemerken den sofortigen UDP-Drop und fallen innerhalb von ~150–300 ms transparent und ohne Nutzerfehlermeldung auf HTTPS via TCP/TLS zurück. Dort greift die SNI-Inspektion.
  - Reiner IP/Port-UDP-Traffic auf anderen Ports bleibt unberührt.
  - `cgroup/connect4/6` deckt verbundene UDP-Sockets ab; die in M6 ergänzten
    `cgroup/sendmsg4/6`-Hooks schließen dieselbe Policy-Lücke für unverbundene
    `sendto()`-/`sendmsg()`-Aufrufe.

---

### ADR-2: Encrypted Client Hello (ECH) Mitigation & Policy
* **Problem:** Bei ECH (Draft IETF TLS ECH) verschlüsselt der Client den inneren Hostnamen (`inner SNI`). Der sichtbare `outer SNI` ist ein generischer Provider-Name (z. B. `cloudflare-ech.com`).
* **Entscheidung:** **ECH als explizit uninspektierbarer Restfall.**
  - Der öffentliche äußere SNI bleibt sichtbar und wird zuerst gegen Exact-/Wildcard-Regeln geprüft. Matcht er, wird die Verbindung regulär als `sni_block` geschlossen.
  - Ein still verworfenes ECH-ClientHello liefert dem Client keine TLS-Retry-Konfiguration und führt in der Praxis zu Retransmits und langen Timeouts. Im Best-Effort-Modus wird ECH deshalb durchgelassen.
  - Im ausdrücklich aktivierten Strict-Modus wird ECH als uninspektierbares TLS via `TC_ACT_SHOT` geschlossen und als `ech_drop` protokolliert.
  - Das ursprünglich geplante Umschreiben von DNS-Type-65-Antworten ist nicht Bestandteil des geladenen BPF-Objekts: Der zusätzliche Ingress-Parser überschritt auf realen Kerneln das Verifier-Komplexitätsbudget.

---

### ADR-3: Post-Quantum TLS & ClientHello-Fragmentierung (ML-KEM / Kyber)
* **Problem:** Post-Quantum Key Exchanges (z. B. `X25519MLKEM768`, Chrome/Firefox Default) vergrößern das ClientHello auf 1,7–2,2 KB, wodurch es über 2 TCP-Segmente fragmentiert wird. TCP-Reassembly im BPF-Verifier ist nicht trivial abbildbar.
* **Entscheidung:** **Begrenzte Inspektion plus explizite Restfall-Policy.**
  1. **Inspektions-Fenster:** Der TC-Parser scannt das erste Segment bis zur TCP-MSS (1460 Bytes). Bei Standard-TLS-Aufbau liegt die SNI-Extension innerhalb der ersten 512 Bytes.
  2. **SNI-Learning:** Nach einem Domain-Treffer wird die Ziel-IP kurzzeitig und cgroup-scoped als BLOCK in der LRU-Map gespeichert. Folgeverbindungen werden damit bereits am Socket-Hook abgewiesen.
  3. **Restfall-Policy:** Liegt die SNI außerhalb des Inspektionsfensters, entscheidet das Strict-Mode-Flag des Ziels (ADR-11): `strict` verwirft die uninspektierbare :443-Session, `best-effort` (Default) lässt sie zu.

---

### ADR-4: LRU-Cache vs. TTL & Precedence bei Shared CDN-IPs
* **Problem:** `BPF_MAP_TYPE_LRU_HASH` eviktiert nur nach Speicherbedarf, nicht nach Zeit (kein echtes TTL). Zudem teilen sich tausende Domains dieselbe CDN-IP (z. B. Cloudflare Anycast-IPs) – ein pauschales `ALLOW` für eine IP würde geblockte Nachbardomains freischalten.
* **Entscheidung:** **Zeitgestempelte Einträge & Strict-Block Precedence.**
  1. **Map-Value mit Verfallszeit:**
     ```c
     struct ip_verdict_value {
         __u8  verdict;            // 1 = BLOCK, 2 = DEDICATED_ALLOW, 3 = SHARED_REINSPECT
         __u32 rule_id;
         __u64 expires_at_ktime;   // bpf_ktime_get_ns() + (ttl_secs * 10^9)
     };
     ```
  2. **Lookup-Validierung:** Bei jedem Lookup wird geprüft: `if (bpf_ktime_get_ns() > val->expires_at_ktime) -> Cache Miss`.
  3. **Precedence-Regel:**
     - Ein `BLOCK`-Verdict für eine IP gewinnt immer über ein vorheriges `ALLOW`.
     - Bei Shared CDN-IPs wird kein permanentes `ALLOW` gecacht, sondern `SHARED_REINSPECT`. Jede neue TCP-Session auf dieser IP durchläuft die SNI-Prüfung.

---

### ADR-5 (korrigiert): Reverse-Label Domain Encoding in `BPF_MAP_TYPE_LPM_TRIE`

**Korrektur zur ursprünglichen Formulierung:** Die Wildcard-Erkennung funktioniert
nicht über ein `\x00`-Suffix am Wildcard-Eintrag, sondern über den **Terminator
am EXACT-Eintrag**: Lookup-Keys tragen immer ein abschließendes `0x00`; der
Exact-Eintrag enthält es ebenfalls (matcht nur die identische Domain), der
Wildcard-Eintrag endet nach dem letzten Label (Byte-Präfix → matcht alle
Subdomains). Die Längenpräfixe je Label verhindern Cross-Label-Fehltreffer
(`*.nexus.de` matcht nicht `nexusstream.de`, da das Längenbyte differiert).
Referenz-Implementierung: `netcenter-core/src/domain_trie.rs` (6 Unit-Tests).
* **Problem:** `LPM_TRIE` matcht längste *Byte-Präfixe* von links nach rechts. Domain-Hierarchien und Wildcards (`*.nexusstream.de`) sind jedoch Suffixe (`de -> nexusstream -> *`).
* **Entscheidung:** **Label-Reversed Normalisierung.**
  1. **Domain-Transformation:** Jede Domain wird vor dem Einfügen in die Map umgekehrt und in Längen-Präfixe zerlegt:
     - `nexusstream.de` $\rightarrow$ `\x02de\x0bnexusstream`
     - `*.nexusstream.de` $\rightarrow$ `\x02de\x0bnexusstream\x00` (Präfix-Match im Trie)
  2. **In-Kernel Lowercasing:** Der SNI-Parser konvertiert ASCII-Großbuchstaben (`A-Z` $\rightarrow$ `a-z`) inline im BPF-Ringpuffer, um Case-Insensitivity RFC-konform zu garantieren.

---

### ADR-6: Verbindungsabbruch – `TC_ACT_SHOT` vs. `-EPERM`
* **Problem:** Das Erzeugen eines echten `TCP RST`-Pakets im TC-Egress-Filter erfordert die Neuberechnung aller TCP/IP-Checksummen, Sequence Numbers und Pseudo-Header im BPF-Code (Verifier-Komplexität).
* **Entscheidung:** **Zweistufige Terminierungsstrategie.**
  1. **Socket-Layer (`cgroup/connect4/6`):** Rückgabe des Verdicts `0`. Die Anwendung erhält sofort und synchron `EPERM` (nicht `ECONNREFUSED`), was Browser als sofortige Blockierung interpretieren. Keine Pakete verlassen das System.
  2. **L7-TC-Egress (Post-Connect SNI Match):** Sofortiger Drop via `TC_ACT_SHOT`. Ergänzend wird die IP in die LRU-Map als `BLOCK` geschrieben. Der lokale Socket stirbt per TCP-Timeout; alle folgenden SYN-Pakete der App auf diese IP werden sofort bei `connect()` per `-EPERM` abgewiesen.

---

### ADR-7: Dynamic Interface- & VPN-Lifecycle
* **Problem:** Der TC-Filter darf nicht an ein statisches Interface gebunden sein, da der Nutzer Interfaces wechselt (z. B. WLAN $\rightarrow$ Ethernet) oder VPNs (WireGuard `wg0`, OpenVPN `tun0`) startet.
* **Entscheidung:** **Integration in den NetCenter Reconciler.**
  - `netcenterd` überwacht Kernel-Netlink-Route-Events (bereits im Limiter implementiert).
  - Bei Default-Interface-Wechsel wird der TC-Filter atomar vom alten Interface gelöst und an das neue Egress-Interface gehängt.
  - Die Socket-Hooks (`cgroup/connect4/6`) sind am Root-Cgroup-Baum befestigt und bleiben über Interface-Wechsel hinweg aktiv.

---

### ADR-8: Fail-Open Safety & Lifecycle-Management
* **Problem:** Ein fehlerhafter BPF-Hook an der Root-Cgroup kann das gesamte System vom Netzwerk abschneiden.
* **Entscheidung:** **Kein Pinning von Program-Links + Emergency-Flush.**
  1. **Automatisches Detach bei Daemon-Crash:** BPF-Links (`bpf_link`) werden **nicht** im BPF-Filesystem (`/sys/fs/bpf`) gepinnt. Sie werden als offene File-Deskriptoren von `netcenterd` gehalten. Stirbt der Daemon (SIGKILL, Panic, Crash), schließt der Kernel die FDs und detacht **alle Hooks automatisch in 0 ms (Fail-Open)**.
  2. **Emergency-Tooling:** `netcenterctl doctor emergency-flush` löscht alle verbleibenden BPF-Maps und TC-Filter.

---

### ADR-9: DNS-Snooping über TC-Ingress (zurückgestellt)
* **Problem:** Ein zusätzlicher DNS-Antwortparser vervielfachte die Verifier-Zustände des bereits komplexen TC-Programms und überschritt auf dem Zielkernel das Limit von einer Million verarbeiteten Instruktionen.
* **Entscheidung:** Der Parser bleibt als native Fixture-Teststrecke in `firewall_parser.h`, aber `firewall_dns_snarf` wird nicht gebaut oder geladen. Die produktive Durchsetzung beruht auf Socket-L3/L4, TC-SNI/ECH, cgroup-scoped SNI-Learning und Strict-Mode. So bleibt der zentrale Sicherheits-Pfad verifier-stabil.

---

### ADR-10: DoH/DoT – dokumentierte Grenze statt Blocker
* **Problem:** Läuft das Betriebssystem/Browser-Setup über DoH oder DoT, ist DNS für NetCenter grundsätzlich unsichtbar.
* **Entscheidung:** **Keine DoH-Blockierung in v1.**
  - DoH-Resolver-Blocklisten sind Whack-a-Mole, brechen legitime Setups und verletzen das NetCenter-Prinzip der vorhersagbaren Netzwerkeffekte.
  - Die Durchsetzung bleibt vom DNS-Pfad unabhängig: ECH-Extension-Drop am TC, SNI-Inspektionsfenster und Strict-Mode (ADR-11).
  - UI formuliert ehrlich „Domain-Blockierung: best effort"; `doctor` zeigt erkannte DoH-Resolver als Hinweis (ohne Enforcement). Eine optionale DoH-Strategie ist ein eigenständiges zukünftiges Projekt.

---

### ADR-11: Strict-Mode pro Ziel (Default: aus)
* **Problem:** PQ-Fragmentierung + DoH + leerer Cache = eine einmalige Verbindung mit unsichtbarem SNI wird durchgelassen. Das muss eine bewusste Nutzerentscheidung sein, kein stiller Bypass.
* **Entscheidung:** **`flags`-Byte pro Regel-Ziel; Bit 0 = `STRICT`.**
  - `strict`: TCP:443 ohne sichtbares SNI im Inspektionsfenster **und** Cache-Miss → `TC_ACT_SHOT` + Ringbuf-Event `reason=NO_SNI_STRICT`. QUIC ist über ADR-1 bereits gedroppt – damit sind alle Bypass-Wege geschlossen.
  - `best-effort` (Default): einmaliges Durchlassen + Event `reason=NO_SNI`.
  - UI: Schalter „Streng: auch nicht inspizierbare HTTPS-Verbindungen blockieren" pro Ziel. `doctor` warnt bei der Kombination `Global + Strict` (Lockout-Risiko, vgl. Safety-Prinzipien des Limiter-Plans).

---

### ADR-12: Backend-Fallback & Regel-States im SNI-Zeitalter
* **Problem:** Ein eBPF-Backend ohne Rückfallweg und mit DNS-basierten Regel-States (`Pending`/`Stale`) ist betrieblich fragil und widerspricht dem bewährten Limiter-Muster.
* **Entscheidung:**
  1. **`FirewallBackendMode { Auto, Bpf, Nftables }`** in `DaemonState` (analog `DownloadBackendMode`). `Auto` wählt BPF, wenn der Feature-Check besteht (connect-Hook attachbar, Ringbuf, LPM-Trie und TCX; Kernel ≥ 6.6), sonst nftables. Der nft-Pfad bleibt voll funktionsfähig und ist der Rollback.
  2. **Regel-States:** Die DNS-basierten Zustände `Pending`/`Stale` entfallen mit M5. Neu: `Armed` (Regel synchronisiert, wartet auf erste Verbindung/Cache-Lernung) und die vorhandenen `Active`/`Failed`/`Unsupported`. Wahrheitsquelle sind Ringbuf-Events und BPF-Counter, nicht DNS.
  3. `doctor` zeigt: gewähltes Backend, gelernte LRU-Einträge (Count), Strict-Flags, Attach-Punkte.

---

## 3. Datenstrukturen & Map-Layout

```c
// Reverse-Domain Trie Key
struct domain_trie_key {
    __u32 prefix_len;       // Bit-Länge von Scope + Domain-Präfix
    __u8  cgroup_id[8];     // 0 = Global, sonst App-Cgroup (little endian)
    __u8  reversed_name[128]; // z.B. "\x02de\x0bnexusstream"
};

// Regel-Payload
struct firewall_rule_value {
    __u32 rule_id;          // persistenter numerischer Handle (bpf_handle aus DaemonState, restart-stabil)
    __u8  action;           // 0 = BLOCK, 1 = ALLOW
    __u8  flags;            // Bit 0 = STRICT (ADR-11)
};

struct domain_scope_value {
    __u8 active;            // Ziel besitzt mindestens eine Domain-Regel
    __u8 strict;            // Ziel blockiert nicht inspizierbares TLS
};

// LRU IP-Cache Key & Value
struct ip_cache_key {
    __u64 cgroup_id;        // Cgroup-Isolierung für App-Regeln
    __u8  family;
    __u8  addr[16];         // Ziel-IPv4 oder IPv6
};

struct ip_cache_value {
    __u8  verdict;          // 1 = BLOCK, 2 = DEDICATED_ALLOW, 3 = SHARED_REINSPECT
    __u32 rule_id;
    __u64 expires_at_ktime; // Verfallszeitpunkt
};

// Event Struct für den BPF Ringbuffer
struct firewall_event_raw {
    __u64 timestamp_ns;
    __u64 cgroup_id;
    __u32 pid;
    __u32 daddr_v4;
    __u16 dport;
    __u8  protocol;
    __u8  action;
    __u32 rule_id;
    char  matched_sni[64];
};
```

---

## 4. Implementierungs-Meilensteine

```mermaid
gantt
    title Implementierungs-Roadmap
    dateFormat  X
    axisFormat %d

    section M1: Socket Layer
    cgroup/connect4 & connect6 Hook       :m1_1, 0, 3
    L3/L4 IP/Port Blocking (-EPERM)       :m1_2, after m1_1, 2
    QUIC (UDP/443) Fallback Drop          :m1_3, after m1_2, 2

    section M2: L7 SNI & Trie
    Label-Reversed LPM Trie Engine        :m2_1, after m1_3, 3
    Zero-Copy TLS ClientHello Parser       :m2_2, after m2_1, 4
    In-Kernel ASCII Lowercasing           :m2_3, after m2_2, 2

    section M2b: Regel-Sync
    bpf_handle & Cgroup-Sync & Strict     :m2b_1, after m2_3, 2

    section M3: State & Telemetrie
    Timed LRU Cache mit Precedence        :m3_1, after m2b_1, 3
    BPF Ringbuffer Integration            :m3_2, after m3_1, 3
    netcenterd Async Event Consumer       :m3_3, after m3_2, 2

    section M4: Lifecycle & Safety
    Unpinned bpf_link Auto-Detach         :m4_1, after m3_3, 2
    Netlink Interface Reconciler Hook     :m4_2, after m4_1, 2
    netcenterctl Emergency Flush          :m4_3, after m4_2, 1

    section M5: UI & Verifikation
    Eliminierung Userspace DNS-Polling    :m5_1, after m4_3, 2
    Backend-Auto & UI-States              :m5_1b, after m5_1, 2
    End-to-End Tests (Anycast, Kyber)     :m5_2, after m5_1b, 3

    section M6: Follow-up
    sendmsg-Hooks (unconnected UDP)       :m6_1, after m5_2, 2
```

### Meilenstein 1: Socket-Layer Enforcement & QUIC Fallback

Status: implementiert (M1).

Abweichung vom ursprünglichen Text: Die Firewall-Hooks leben in der **eigenen
Objektdatei `bpf/netcenter_firewall.bpf.c`** (nicht in `netcenter_mark.bpf.c`).
Der Limiter lädt über `bpftool` mit Pinning; die Firewall benötigt laut ADR-8
aber ungepinnte, vom Daemon gehaltene Links (Fail-Open bei Crash). Beides in
einem Objekt zu mischen ist nicht möglich — deshalb separates Objekt, gebaut
mit `just build-bpf-firewall`, geladen über **aya** (`CgroupSockAddr`) in
`netcenterd/src/firewall/bpf_enforcer.rs`.

- [x] Eigenes BPF-Objekt mit `SEC("cgroup/connect4")` und `SEC("cgroup/connect6")`.
- [x] Atomare Extraktion von `pid`, `uid` (via `pid_tgid`), `cgroup_id`.
- [x] L3/L4-Filterung (Hash-Map `firewall_l4_rules_map`, App-Scope vor Global;
      Varianten exakt / any-port / any-addr+any-port) mit direktem Verdict-0-Return (`EPERM`).
- [x] Sperrung von UDP/443 für Ziele mit aktiven Domain-Regeln (ADR-1) via
      cgroup-scoped `domain_scope_map` mit separatem Global-Fallback.
- [x] Ringbuf-Events für Drops (`firewall_events_map`, Consumer folgt in M3).
- [x] Userspace-Anbindung: aya-Loader, Config-/Regel-Sync, env-gegate Aktivierung
      (seit M5 via `FirewallBackendMode` aktiviert — `netcenterctl firewall backend bpf` —,
      optional `NETCENTER_FIREWALL_BPF_OBJECT=...`);
      Sync an allen Firewall-Mutationspunkten (Enable/Disable, Pause/Resume,
      Regel-Add/Remove/Toggle, Daemon-Start). 7 Unit-Tests für Key-/Value-Encoding,
      Regel-Auswahl und Cgroup-Scoped-Einträge.

### Meilenstein 2: L7-SNI Engine & Label-Reversed LPM Trie

Status: implementiert (M2).

- [x] `domain_rules_map` als cgroup-scoped `BPF_MAP_TYPE_LPM_TRIE`
      (`BPF_F_NO_PREALLOC`, 4096 Einträge). App-Lookup vor Global-Fallback;
      eine App-Domain-Regel kann nicht auf andere Anwendungen übergreifen.
- [x] Userspace-Encoder `netcenter-core/src/domain_trie.rs` (Reverse-Labels mit Längenpräfix + Terminator; Cap 128 Bytes wegen BPF-Stack-Budget; Validierung: Trailing-Dot, leere/überlange Labels, Wildcard-Form `*.`).
- [x] `parse_firewall_endpoint` akzeptiert Wildcard-Domains (`*.example.com`).
- [x] BPF TC-Egress Classifier `firewall_sni_filter`: TLS-ClientHello-Parsing (Content-Type, Legacy-Version, Handshake-Type, Session/Cipher/Compression-Skips, Extensions), SNI-Extraktion, Inline-Lowercasing, Trie-Lookup → `TC_ACT_SHOT` + LRU-Lernung (ADR-6) + Ringbuf-Event; ECH-Extension (`0xfe0d`) wird in Best-Effort durchgelassen und nur in Strict geblockt (ADR-2).
- [x] Parser als **pure-C-Header** (`bpf/firewall_parser.h`, keine BPF-Helfer) — identische Quelle für Verifier und Native-Tests.
- [x] **Fixture-Tests** (`just test-bpf-firewall-parser`): minimaler Hello, PQ-gepolstert (~1,9 KB), auf erstes MSS fragmentiert (→ Miss), ECH, ohne SNI, uppercase SNI, DNS-Response mit Kompressions-Pointern + A/AAAA, Query-Abwehr.
- [x] DNS-Parser-Fixtures bleiben nativ getestet; der experimentelle
      TC-Ingress-Hook wurde nach realen Verifier-Limitüberschreitungen aus dem
      produktiven Objekt entfernt (ADR-9).
- [x] Connect-Hooks prüfen zusätzlich den gelernten LRU-Verdict (timed, ADR-4) → gelernte Blocks greifen bereits beim `connect()`.
- [x] Userspace-Sync: `build_domain_entries` + `sync_domain_rules` (remove-then-insert mit Tracking), cgroup-scoped Domain-/Strict-Sync und TCX-Egress-Attach am aktuellen Default-Interface; Interface-Lifecycle folgt in M4.

### Meilenstein 2b: Regel-Synchronisation

Status: implementiert (M2b).

- [x] Persistente `bpf_handle: u32` pro Firewall-Regel: `DaemonState.firewall_rule_handles` (HashMap rule_id→handle) + `firewall_handle_next`-Zähler, serialisiert über rules.json (`#[serde(default)]`, Legacy-States laden mit Defaults). Handles starten bei 1, werden nie wiederverwendet, Zähler bleibt nach Reload vor Max. Allocation bei Regel-Persistierung, Freigabe bei Regel-Löschung. Fallback im Sync: deterministischer FNV-Hash, falls kein Handle existiert.
- [x] Cgroup-ID-Sync für App-Regeln: `sync_firewall_bpf_with` (freie Funktion, von Manager-Methode **und** neuem 2-s-Loop `spawn_firewall_bpf_sync_loop` genutzt) aktualisiert die cgroup-scoped L4-Einträge bei App-Churn ohne Warten auf Regel-Mutationen; App beendet → Einträge entfernt.
- [x] `flags`-Byte (ADR-11): `DaemonState.firewall_strict_targets` (persistiertes Set, Key = `global` oder AppIdentity-String) → Sync in `firewall_rule_verdict.flags`/`domain_rule_verdict.flags` (Bit 0) und `domain_scope_map`. Global- und App-Strict wirken am TC-Layer jeweils nur im passenden Cgroup-Scope. D-Bus: `GetFirewallStrictTargets`, `SetFirewallStrict(target_key, strict)` (+ Packaging-Policy), `FirewallStatus.strict_targets` für UI/CLI.

### Meilenstein 3: Timed LRU-Cache & Ringbuffer-Telemetrie

Status: implementiert (M3; LRU + Precedence teilweise bereits mit M2).

- [x] `ip_verdict_lru_map` mit `expires_at_ktime`-Validierung (M2): abgelaufene Einträge sind Cache-Miss.
- [x] Precedence: das LRU speichert **ausschließlich** cgroup-scoped `BLOCK`-Verdicts nach SNI-Treffern — `BLOCK` kann `ALLOW` damit konstruktiv nie unterlaufen; Nicht-Block-Verdicts werden nicht gecacht, jede Session auf einer Shared-CDN-IP wird erneut per SNI geprüft (`SHARED_REINSPECT`-Semantik ohne eigenen Verdict-Typ).
- [x] Ringbuf-Einbindung: `FirewallBpfEnforcer::spawn_ringbuf_consumer` nimmt die Map per `take_map` und betreibt einen dedizierten Consumer-Thread (50 ms Poll, kein Async-Fd-Bedarf); Mehrfach-Attach ist durch `take_map` geschützt.
- [x] Async-Verarbeitung: Kernel-Records (`struct firewall_event`, 48-Byte-Layout) werden zu `FirewallEvent` geparst (`kernel_event_from_bytes`, Unit-getestet inkl. Short-Record-Abwehr), der numerische BPF-Handle wird über `firewall_rule_handles` zurück zur Regel-UUID aufgelöst (Fallback `bpf:<id>`), Reason-Labels sind stabil (`sni_block`, `quic_fallback`, `learned_block`, `ech_drop`, `l4_rule`, `no_sni_strict`).
- [x] Streaming: Events landen im bestehenden `FirewallEventStore` → D-Bus `GetFirewallEvents` → UI-Aktivitätsfeed und `netcenterctl firewall events` zeigen nun **echte Kernel-Drops** inkl. Reason-Tag (UI-Subtitle `· sni_block`, CLI-Suffix).

### Meilenstein 4: Lifecycle, Interface-Tracking & Safety

Status: implementiert (M4).

**Lessons Learned (Live-Betrieb):** aya akzeptiert für `BPF_PROG_TYPE_SCHED_CLS`
ausschließlich die Section `classifier` — generische Namen (`tc`, `tc/egress`,
`tc/ingress`) werden beim Objekt-Parsing mit `invalid program section`
verworfen, bevor irgendein Programm geladen wird. Die Richtung (egress/ingress)
wird ausschließlich beim `attach()` gewählt. Regression geschützt durch
`object_parses_with_aya_if_present` (testet das gebaute Objekt gegen ayas
Parser + alle vier Programmnamen).

**Zweite Lessons Learned (Verifier):** Paket-Pointer (`skb->data`) dürfen im
BPF nicht in den Stack gesichert und wieder geladen werden — der Verifier
invalidiert die Bounds (EACCES beim PROG_LOAD). Die Parser nutzen deshalb
skalare Positions-Cursor mit unmittelbaren Bounds-Prüfen (FP_READ-Makros);
`fp_cursor` wurde entfernt. Eine weitere Live-Erkenntnis: klassische Netlink-
TC-Filter überleben den Prozess und sammelten sich bei Neustarts an. Die
Firewall verlangt deshalb TCX (Linux ≥ 6.6); dessen ungepinnter Link-FD wird
beim Prozessende garantiert geschlossen. Ein Startup-Reconciler entfernt
gezielt Altfilter mit dem BPF-Namen `firewall_sni_filter`.

- [x] Unpinned `bpf_link`: cgroup- und TCX-Links werden vom Daemon gehalten;
  Crash/SIGKILL detacht alle Hooks sofort (Fail-Open, ADR-8). Ein expliziter
  `Drop` deckt kontrollierte Backend-/Interface-Wechsel ab.
- [x] Interface-Lifecycle (ADR-7): `FirewallBpfEnforcer::ensure_tc_interface`
  vergleicht im 2-s-Sync-Loop die aktuelle Default-Route (`default_interface`)
  mit der attachierten Schnittstelle und zieht die TC-Filter bei
  VPN-/Interface-Wechsel atomar um (`take_link` + `detach`, Fehler beim
  verschwundenen Interface werden ignoriert). Die Cgroup-Hooks am Root-Baum
  bleiben interface-unabhängig aktiv. Same-Interface-Aufrufe sind No-Ops.
- [x] `netcenterctl doctor emergency-flush`: entfernt die nftables-Tabelle
  `inet netcenter_firewall` (Abwesenheit = INFO), meldet geladene
  Firewall-eBPF-Programme aus `bpftool prog show` (WARN, falls ein Daemon
  noch läuft — niemals kill), entfernt gezielt alte klassische Netlink-TC-
  Filter, räumt ein ggf. verbliebenes Pin-Verzeichnis
  `/sys/fs/bpf/netcenter_firewall` weg und weist darauf hin, dass die
  ungepinnten Hooks mit dem Daemon sterben und Limiter-Artefakte unberührt
  bleiben. Reiner Report-Kern ist unit-getestet (`summarize_firewall_programs`,
  Report-Struktur).

### Meilenstein 5: Userspace Cleanup, Backend-Auto & End-to-End Verifikation

Status: implementiert (M5; E2E-Verifikation = manuelle Matrix unten).

- [x] `FirewallBackendMode { Auto, Bpf, Nftables }` (ADR-12): persistiert in
  `DaemonState` (serde-default, Legacy-States laden als Auto), D-Bus
  `Get/SetFirewallBackendMode`, CLI `netcenterctl firewall backend [mode]`.
  Feature-Check: `Auto` → Bpf, wenn das Objekt existiert (installiert oder
  `target/bpf`), sonst Nftables. Der nft-Pfad bleibt vollständiger Rollback.
- [x] Userspace-DNS eliminiert: `apply_firewall_plan` (nft) und der
  Hostname-Refresh-Loop (`getaddrinfo`, 60-s-Jitter) laufen **ausschließlich**
  bei effektivem Nftables-Backend (`uses_nftables_firewall_backend`-Gate am
  Startup-Apply, Loop-Spawn und DNS-Refresh); im Bpf-Modus warten
  Hostname-Regeln auf SNI-Treffer statt resolviert zu werden.
- [x] UI-Regel-States: neues `FirewallRuleState::Armed` — im Bpf-Modus werden
  `Pending`-Hostname-Regeln (kein Userspace-DNS mehr) als „Synced into kernel
  maps; waits for the first connection" gemeldet. Der erste echte Kernel-
  Treffer befördert die zugehörige Regel zu `Active`; synthetische `bpf:0`-
  Events zählen nicht. Doctor (Counts, Labels, Finding), CLI-State-Label und
  Status-JSON führen `Armed` durch.
- [x] `FirewallStatus.backend` meldet den **effektiven** Backend-String
  (`ebpf`/`nftables`); Backend-Wechsel detacht sofort die BPF-Hooks und
  reapplyt den anderen Pfad.
- [x] Koexistenz: Firewall-SNI-Drop läuft am TC-Egress **vor** dem Qdisc-
  Shaping (spart Bandbreite); der Limiter nutzt TCX-Ingress + qdiscs — keine
  Prioritätskonflikte; Cgroup-Hooks sind unabhängig.
- [ ] Manuelle E2E-Matrix (Live-Host, siehe `docs/manual-firewall-test.md`):
  fragmentierter PQ-ClientHello (X25519MLKEM768), Cloudflare-Anycast-Rotation,
  Regel-Umschalten < 5 ms, Limiter+Firewall gleichzeitig.

### Meilenstein 6 (Follow-up): sendmsg-Hooks

Status: implementiert (M6).

- [x] Eigene `cgroup/sendmsg4`-/`cgroup/sendmsg6`-Programme für Ziele, die
  über `sendto()`/`sendmsg()` auf unverbundenen UDP-Sockets angegeben werden.
- [x] Gemeinsamer `firewall_decide()`-Pfad mit `connect4/connect6`: identische
  L3/L4-Regeln, gelernte IP-Blocks, Cgroup-Zuordnung, Events und QUIC-Fallback.
- [x] Aya-Loader hängt beide Programme am Root-Cgroup mit den Attach-Typen
  `UDPSendMsg4`/`UDPSendMsg6` an; Links bleiben ungepinnt (ADR-8).
- [x] Objekt-Regressionstest verlangt alle vier Cgroup-Programme; manueller
  `sendto()`-Smoke-Test siehe `docs/manual-firewall-test.md`, Test J.

---

## 5. Test- & Verifikationsmatrix

| Testfall | Testmethode | Erwartetes Ergebnis |
| :--- | :--- | :--- |
| **QUIC Bypass** | `curl --http3 https://blocked.de` | UDP/443 gedroppt $\rightarrow$ Fallback auf TCP $\rightarrow$ Blockiert |
| **ECH Best-Effort** | Chrome mit aktiviertem ECH, Strict aus | Sichtbarer Outer-SNI wird gefiltert; unbekannter Inner-SNI läuft ohne künstliche Retransmit-Timeouts |
| **ECH Strict** | Chrome mit aktiviertem ECH, Strict an | Uninspektierbare Verbindung wird geschlossen und als `ech_drop` protokolliert |
| **Post-Quantum TLS** | TLS 1.3 Handshake mit `X25519MLKEM768` (1,8 KB Hello) | SNI im Inspektionsfenster erkannt; Strict blockiert den uninspektierbaren Restfall |
| **Shared CDN-IP** | `blocked-site.com` und `allowed-site.com` auf gleicher IP | `blocked-site.com` = Block, `allowed-site.com` = Allow |
| **Crash Safety** | `kill -9 $(pidof netcenterd)` | Alle BPF-Links detachen sofort $\rightarrow$ Netzwerk bleibt 100 % offen |
| **Startup Latenz** | `netcenterctl firewall enable` Zeitmessung | Aktivierung in **< 10 ms** ohne DNS-Wartezeit |
| **Strict-Mode** | Domain-Regel + Strict + PQ/DoH-Szenario | Uninspektierbare :443-Session wird gedroppt, Event `NO_SNI_STRICT` |
| **Best-Effort Default** | dgl. ohne Strict | Session läuft einmalig, Event `NO_SNI`, keine dauerhafte Öffnung |
| **App-Isolation** | App-Regel `*.example.com`, Abruf aus Ziel-App und zweiter App | Ziel-App wird blockiert; zweite App bleibt unbeeinflusst |
| **Unconnected UDP** | `sendto()` an UDP/443 bei aktiver Domain-Regel | `sendmsg4/6` liefert sofort `EPERM` |
| **Backend-Rollback** | `FirewallBackendMode=Nftables` erzwingen | nft-Pfad übernimmt vollständig, BPF-Hooks detach |
| **Crash während Aktiv** | `kill -9` mit aktiven Domain-Regeln | Hooks detach (Fail-Open), Regeln bleiben persistiert, Neustart armed sofort |

---

## 6. Kernel-Anforderungen & Integrationsnotizen

| Feature | Minimum Kernel | CachyOS-Ziel |
| :--- | :--- | :--- |
| `cgroup/connect4/6` | 4.17 | ✓ |
| `BPF_MAP_TYPE_LPM_TRIE` | 4.8 | ✓ |
| `BPF_MAP_TYPE_LRU_HASH` | 4.10 | ✓ |
| Bounded Loops (Verifier) | 5.3 | ✓ |
| `BPF_MAP_TYPE_RINGBUF` | 5.8 | ✓ |
| TCX (`BPF_LINK_TYPE_TCX`) | 6.6 | ✓ |

Integrationsnotizen:

- **Map-Lifecycle:** Firewall-Maps werden **nicht** gepinnt (ADR-8). `domain_rules_map` und `domain_scope_map` werden bei jedem Daemon-Start vollständig aus `rules.json` und den laufenden App-Cgroups rebuildet; der LRU-Inhalt ist bewusst flüchtig.
- **Koexistenz mit dem Limiter:** `bpf/netcenter_mark.bpf.c` und `bpf/netcenter_firewall.bpf.c` sind getrennte Objektdateien mit eigenen Maps und Sektionen. TC-Priorität: Firewall-Drop **vor** Shaping-Strukturen (spart Bandbreite).
- **pkcheck-Fix (2026-08):** Der blockierende `pkcheck`-Aufruf im Async-Executor wurde auf `spawn_blocking` umgestellt. Er war die Hauptursache der beobachteten Aktivierungs-Latenzen neben dem DNS-Polling; letzteres entfällt mit M5 vollständig.
