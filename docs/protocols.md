# Protocol support in PostPlus

The following sections describe supported protocol operations and their limits. Each protocol service runs in its own process and uses PACE through the shared connection layer. The test suite covers TLS authentication, folder discovery, listing, message retrieval and synchronization with independent Python and libcurl clients; it does not certify every mail application or optional protocol extension.

## Browser connections

HTTPS listeners negotiate HTTP/2 using ALPN (h2). A browser can load several resources over the same connection. Each connection supports 16 open streams and up to four active handlers. Webmail, administration and the temporary setup wizard also accept HTTP/1.1 clients. No separate HTTP/2 port is needed.

Plain HTTP and internal loopback RPC use HTTP/1.1. When a reverse proxy terminates TLS, configure browser-facing HTTP/2 on the proxy. The proxy can keep using HTTP/1.1 to reach PostPlus.

## Transport and authentication

SMTP `STARTTLS`, POP3 `STLS`, and IMAP `STARTTLS` use the configured server certificate and key. After a TLS upgrade, clients must authenticate again; SMTP also requires a new greeting. Failed TLS negotiation closes the connection. Authentication over plaintext is permitted only when both `allow_insecure_auth` is true and the socket peer is loopback. Use the default false value in deployed configurations.

Default public ports are SMTP 25, submission 587, SMTPS 465, POP3 110/995, and IMAP 143/993. Port 587 requires STARTTLS and authentication; port 465 requires implicit TLS and authentication. Ports 995 and 993 use implicit TLS. The four encrypted client listeners start only when both TLS certificate and key are configured, and each can be disabled by setting its port to `0`. The loopback plaintext-authentication option never permits plaintext authentication on submission 587. SMTP 25 accepts unauthenticated mail only for existing local recipients. Explicitly configured ports are preserved.

Accounts use full email addresses. SMTP PLAIN authorization identities must be empty or equal to the authenticating username. Authentication, mailbox operations, and queue submissions use authenticated internal RPC; a failed dependency produces a protocol error rather than accepting unpersisted work.

Each protocol connection closes after `max_auth_attempts` failed credential checks (default 5, bounded to 1–20). Authentication also uses a shared source-IP policy in the authentication service, across SMTP, IMAP, POP3, Webmail, administration and API credentials. By default, five unknown-account attempts or twenty total failures from one IP within five minutes create a fifteen-minute login ban. Malformed authentication payloads count as failures. Counters and bans persist in the authentication database, so reconnecting or restarting a protocol process cannot reset them. Successful logins do not clear earlier failures from the same IP.

Authentication audit logs record the socket peer IP, protocol, attempted account, result and ban events without passwords, API keys or SASL payloads. Forwarding headers supplied by clients are not trusted as source IPs. Administrators can change thresholds, observation windows and ban durations, allowlist IP addresses or CIDR ranges, and inspect, add or remove bans in the Security panel. Manual bans can be timed or permanent; automatic bans remain temporary. Policy edits apply immediately; active bans remain until expiry or removal. Permanent bans survive restarts and require administrator removal or replacement.

All public listeners reject banned socket IPs before TLS, greetings or protocol input, including unauthenticated SMTP reception on port 25 and HTTP connections carrying existing browser cookies. The authenticated internal IP lookup has a two-second total deadline; unavailable or incompatible auth also closes the connection. Internal RPC and first-run setup remain available. Existing open sockets are not forcibly closed, but credential checks still enforce bans with SMTP 421, IMAP NO [UNAVAILABLE] followed by BYE, or POP3 -ERR [LOGIN-DELAY] and close the connection. Permanent-ban replies advise contacting the administrator instead of waiting. Recover through an unblocked administrator IP or trusted local RPC; see [IP security](security.md).

## SMTP

Implemented commands: `EHLO`, `HELO`, `STARTTLS`, `AUTH PLAIN`, `AUTH LOGIN`, `MAIL FROM`, `RCPT TO`, `DATA`, `RSET`, `NOOP`, `HELP`, `QUIT`.

- EHLO advertises SIZE, 8BITMIME, HELP, and authentication/TLS capabilities only when available in the current connection state.
- Ordinary commands are bounded to 512 bytes including CRLF (AUTH permits the larger RFC 4954 limit). DATA lines are bounded to 1,000 bytes including CRLF, excluding the extra transparency dot. The configured message size limit applies to the unstuffed message including line endings. `max_recipients` bounds each transaction (default 100, bounded to 1–100, matching storage and Webmail).
- `smtp_data_timeout_seconds` limits the entire DATA reception stage (default 120; configuration must be an integer from 1 to 3,600). Continuous valid lines do not extend this absolute deadline. Expiry closes the connection without queuing partial mail. Once the terminating dot is received, ordinary operation timeouts apply again to storage and the SMTP response.
- `MAIL FROM` accepts ESMTP `SIZE` and `BODY=7BIT`/`BODY=8BITMIME` parameters. Duplicate or unsupported MAIL parameters and all RCPT parameters are rejected. An empty reverse path is accepted for delivery status messages.
- Local recipients must exist in the authentication service. External recipients require an authenticated session and enabled direct or relay delivery.
- Dot transparency is implemented. DATA receives a successful final response only after the storage service durably queues all recipient jobs. Scanning happens in the delivery process; policy rejections are retained in the queue for operator inspection.
- STARTTLS resets the authentication and transaction state. Messages cannot request a TLS upgrade partway through a transaction.
- A new MAIL command resets the old transaction even if its address or SIZE argument is rejected, so old recipients cannot leak into a later submission.

Outgoing delivery supports public MX lookup, priority/address failover, bounded retries and RSA-SHA256 DKIM signing. Direct mode uses TCP 25 and verified STARTTLS when offered; required TLS can be selected. Remote public recipients cannot route delivery to private/loopback addresses. Not implemented: SMTPUTF8, 8BITMIME negotiation, CHUNKING/BDAT, DSN negotiation/generation, incoming SPF/DKIM/DMARC verification, DANE and MTA-STS.

## POP3

Implemented commands: `CAPA`, `STLS`, `USER`, `PASS`, `AUTH PLAIN`, `AUTH LOGIN`, `STAT`, `LIST`, `UIDL`, `RETR`, `TOP`, `DELE`, `RSET`, `NOOP`, `QUIT`. SASL supports initial responses, challenge responses and cancellation. CAPA advertises password mechanisms only when secure authentication is available. PIPELINING is supported.

The mailbox is snapshotted after successful authentication. Message numbers are stable within the session. UIDL uses the persisted UID. DELE marks messages within the session, RSET clears those marks, and QUIT commits all deletions in one storage transaction. Disconnecting does not commit deletions. RETR/TOP use CRLF and dot-stuff response lines. New mail is visible after reconnecting. A maildrop lease prevents simultaneous POP3 transactions for the same account across both listeners. IMAP or Webmail can still remove a message before RETR. Authenticated idle sessions remain open for at least ten minutes; command reads retain the configured short deadline.

LIST and STAT sizes count the canonical CRLF message returned by RETR, excluding transparency dots and the terminating line. Imported LF-only messages and messages without a final newline therefore report their download size rather than their stored byte count. Size metadata is cached; existing maildrops populate it on their first POP3 login after upgrading.

Not implemented: APOP and server-managed expiry policies. APOP is not advertised; clients use TLS with a supported password mechanism.

## IMAP

IMAP starts with `INBOX`, `Sent`, `Drafts`, `Trash`, `Junk`, and `Archive`, and supports persistent client-created folders and subscriptions. It provides the core mailbox workflows below together with negotiated extensions for authentication, discovery, MIME retrieval and live synchronization. Folder names use modified UTF-7 on the IMAP wire and UTF-8 in storage and HTTP; names are bounded to 255 UTF-8 bytes and 16 hierarchy components, with at most 1,000 folders per account. System folders cannot be deleted or renamed.

Implemented commands:

- `CAPABILITY`, `STARTTLS`, `LOGIN`, `AUTHENTICATE PLAIN`, `AUTHENTICATE LOGIN` with continuation or SASL initial response, `NOOP`, `LOGOUT`, `ID`, `NAMESPACE`, `IDLE`.
- `LIST`, `LSUB`, `CREATE`, `DELETE`, `RENAME`, `SUBSCRIBE`, `UNSUBSCRIBE`, `SELECT`, `EXAMINE`, `STATUS`, `CHECK`, `CLOSE`, `UNSELECT`, `EXPUNGE`, `UID EXPUNGE`. Folder hierarchies and subscriptions persist. LIST reports special-use folders and hierarchy attributes; extended discovery can select subscribed or special-use folders and request return attributes.
- `FETCH` and `UID FETCH`: `FLAGS`, `UID`, `INTERNALDATE`, `RFC822.SIZE`, `RFC822`, `RFC822.HEADER`, `RFC822.TEXT`, `ENVELOPE`, `BODY`, `BODYSTRUCTURE`, `FAST`, `ALL`, `FULL`, `BODY[]`, `BODY[HEADER]`, `BODY[TEXT]`, `BODY[HEADER.FIELDS (...)]`, and `BODY[HEADER.FIELDS.NOT (...)]`. Numeric MIME sections, nested `message/rfc822` sections, BODY.PEEK variants, and `<offset.count>` partial reads are supported. Fetches retain original transfer-encoded bytes; missing numeric parts return NIL.
- `STORE` and `UID STORE`: FLAGS, +FLAGS, -FLAGS and their .SILENT variants, for `\Seen`, `\Answered`, `\Flagged`, `\Draft`, `\Deleted` and bounded custom keyword atoms. Flags persist and synchronize between clients. EXPUNGE/CLOSE commit marked deletions atomically; UID EXPUNGE restricts deletion to the specified UIDs. EXAMINE prevents changes and CLOSE on an examined mailbox simply deselects it.
- `APPEND` accepts a synchronizing message literal within the configured message size limit, optional persistent flags, and an optional internal date. `APPENDUID` reports the durable new UID. `COPY`/`UID COPY` and `MOVE`/`UID MOVE` retain content, date, and persistent flags, enforce quota, and return `COPYUID`; moves assign a fresh destination UID atomically.
- `SEARCH` and `UID SEARCH`: sequence sets, UID sets, ALL, SEEN, UNSEEN, ANSWERED, UNANSWERED, FLAGGED, UNFLAGGED, DRAFT, UNDRAFT, DELETED, UNDELETED, RECENT, NEW, OLD, KEYWORD, UNKEYWORD, HEADER, FROM, TO, CC, BCC, SUBJECT, BODY, TEXT, LARGER, SMALLER, BEFORE, ON, SINCE, SENTBEFORE, SENTON, SENTSINCE, NOT, OR, and parenthesized AND groups. US-ASCII and UTF-8 charset labels are accepted. String matching folds ASCII case; general Unicode case folding and charset conversion are not implemented. MIME body searches inspect decoded leaf content. Recent arrivals are atomically claimed by a writable selection and retained for that session; EXAMINE, STATUS and Webmail reads do not consume Recent. Migrated historical mail starts as old.
- `STATUS`: MESSAGES, RECENT, UIDNEXT, UIDVALIDITY, UNSEEN.

UIDs and UIDVALIDITY persist across service restarts. Message numbers remain fixed during FETCH/STORE/SEARCH; NOOP and IDLE refresh the selected mailbox and announce additions, removals and flag changes. Authenticated connections may wait thirty minutes for the next command; active command reads retain the configured short timeout. IDLE polls at one-second intervals and requires DONE before another tagged command. Reads of message bodies mark Seen unless PEEK or EXAMINE applies. Synchronizing command literals are accepted up to 16 KiB each, with at most 8 literals and 64 KiB per command; APPEND's final message literal instead uses the configured message size limit. LITERAL- permits non-synchronizing literals up to 4,096 bytes. Invalid framing closes the connection to prevent command desynchronization. Unadvertised optional extensions are not implied by IMAP4rev1; unsupported operations return tagged BAD/NO.

POP3 reads only `INBOX`; its QUIT deletions and IMAP EXPUNGE/CLOSE permanently remove messages as required by those protocols. Webmail's Delete action moves mail to Trash and permanently deletes it only when already in Trash. Messages moved between folders receive fresh IMAP UIDs; draft content replacements do too. Protocol deletions check the selected folder and snapshotted UID so a concurrent move cannot accidentally delete a message from its new location. Authenticated SMTP submissions and Webmail sends store a Sent copy atomically with queue acceptance; inbound unauthenticated SMTP does not create a Sent copy. SMTP Sent ownership follows the authenticated account.

## MIME

The shared `postplus::mime` library supports unfolded headers, multipart boundaries and nested parts, message/rfc822 nesting, base64, quoted-printable, and RFC 2047 B/Q encoded words. Parsing bounds total input and aggregate decoded bytes (including nested message containers), header bytes, header count, part count, and nesting depth. Malformed transfer encodings, duplicate structural MIME headers, and incomplete multipart bodies are rejected.

IMAP uses a separate bounded wire-structure parser for metadata and numeric sections. It preserves ordinary leaf transfer encodings without decoding them, so unfamiliar encodings or malformed attachment payloads do not prevent retrieval of the remaining message. Embedded RFC 822 messages are decoded only to expose their nested structure; unencoded nested bodies are not repeatedly counted against the message size limit. ENVELOPE reads only headers. Multipart structures follow RFC 3501 child adjacency, and non-ASCII metadata uses IMAP literals rather than eight-bit quoted strings.

MIME leaf bodies remain decoded bytes in their original character set. Display helpers convert declared charsets to UTF-8, including Chinese legacy encodings, and decode RFC 2047 header charsets; storage and protocol fetches preserve the original message. Multipart alternatives expose plain text and HTML, related raster CID images are available to the isolated browser renderer, and attached RFC 822 messages have separate forwarded views. The composer produces text/plain UTF-8 messages, folded encoded subjects, Date, Message-ID, and MIME headers. It validates sender/recipient addresses and rejects CR/LF/NUL subject injection. Attachment composition, S/MIME, and PGP/MIME are outside this initial API.
