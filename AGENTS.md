# Cluster OBD Flasher instructions

These rules apply to maintained code, tests and documentation. The desktop uses Python 3.10+ and PySide6 on macOS and Linux.

## Scope and behaviour

- Inspect existing code and preserve unrelated changes. Keep generated builds, environments, logs, private BIN files and SP-Daten artifacts out of version control.
- Use Cluster OBD Flasher as the application name, window title and README title. Keep Python application code in `src/` and use `start.sh` as the entry point.
- Keep the project local without GitHub Actions, a `docs/` directory or explanatory UI panels.
- Keep instructions neutral: state required behaviour and technical constraints without attributed requests, complaint narratives or development history.
- Keep the UI limited to serial-port selection, BIN selection, Refresh, Flash, Read coding, Write coding, a progress bar and logging. Use genuine titled GroupBoxes: BIN selection, Browse and Flash inside Flashing; Read coding and Write coding inside Coding. The shared serial selection and Refresh stay above both groups; progress and logging stay below. Keep action buttons compact at equal fixed widths derived from their native size hints. Coding requires a connection, independently of BIN selection. List actual serial device paths without adapter or protocol settings. Detect the generation through bytes `data[4:7]` of the cluster's hardware reference: N21/M90F394H, LV0/M90F395H and CV0/M90F395HA. Use English text, Qt Fusion, the system palette, readable spacing and a decimal point.
- Support M90F394H, M90F395H and M90F395HA through the corresponding identified programming profile. Distinguish implemented transport/profile support from verification with original firmware.
- Follow the SP-Daten/WinKFP programming jobs and their cluster responses. Signature verification and programming acceptance belong to the cluster. Do not add host signature checks, local firmware allowlists, security bypasses or invented success responses.
- Keep BIN bytes unchanged. Report progress from acknowledged transfers and success only after the required cluster jobs complete.
- Preserve active user programming sessions. Check the visible application and transport state before restarting either endpoint; run integration tests on separate instances, ports and temporary images.
- Keep protocol, transport and Qt presentation separate. Perform blocking communication in a worker and update widgets through Qt signals. Handle partial reads, bounded waits, failure and shutdown without concurrent socket ownership.
- Use the selected BMW K+DCAN serial device for normal operation. Enumerate without opening ports, require an explicit selection and preserve it on Refresh while available. Disable connection and transfer controls during programming or coding. TCP is an explicit integration-test transport only; never add an emulator/TCP choice to the port list.
- Coding uses normal ECU read/write/reset jobs with NETTODAT TRC/MAN files. Validate the catalog and every target block before writing, preserve masked/reserved fields, calculate declared coding checksums and verify readback before and after reload. Report ECU rejection codes and potentially partial writes. Keep the extension wire layout compatible with the firmware and emulator codecs; optional DID support does not discover parameter meanings. Save exports atomically after a complete read.
- Successful stock coding reads do not establish support for additional block 3F00. If a requested extension block is absent or invalid, identify that block and the ECU rejection or validation reason during preflight, before writing any stock block. Do not silently drop requested additional parameters or manufacture missing firmware support.
- A complete 3F00 export with erased FF/FF marker/schema may contain selected ECU values and feature flags. Initialize the known metadata/checksum, retain current/default reserved and unselected FF ECU fields, and apply FF feature flags normally. An entirely erased export makes no change. Reject other unsupported headers and unknown selected ECU values; preserve masked updates, readback and reload verification.
- Keep transport diagnostics device-neutral. EOF reports a closed OBD connection; diagnostic acceptance comes from received ECU responses.
- Serial timeouts must tolerate USB/driver chunk delivery and host scheduling delays. Consume queued bytes before declaring a receive timeout, keep waits bounded and cancellation responsive, and validate echo, checksum and addresses strictly. Echo errors include the byte position, expected/received byte, service and packet length. Never automatically resend coding or programming requests after an ambiguous transport failure. Cover delayed chunks, queued data after scheduling pauses and consecutive coding reads in transport tests.
- Derive the minimum response-to-request interval from the cluster SGBD, rather than generic BMW-FAST defaults. KOMB60 communication parameter 3 requires 20 ms. Apply this after the final response, including NRC 0x78 continuation; test the transmitted timestamps over consecutive requests.
- Keep serial settings fixed for an open connection. pySerial timeout assignments reapply Windows SetCommState, including UART settings, so do not change read/write timeout properties during telegram exchange. Use nonblocking reads with bounded software deadlines and cancellation. Regression fixtures must use the real pySerial property setters and detect reconfiguration during traffic.
- Honour response-pending timing independently from the ordinary reply timeout: the KOMB60 serial profile allows the initial NRC 0x78 and two repeats, with a 5-second interval after each. Explicit routine budgets remain absolute and must be forwarded even without an ordinary timeout override. Consume validated queued responses before declaring timeout, but honour cancellation before accepting them. Do not resend a request while awaiting its continuation.
- Keep binary data as bytes and document only established fields and operations. Keep technical constraints in code comments and tests.

## Python conventions

- Use four spaces per indentation level, no tabs, and one statement per line.
  Do not combine statements with semicolons or put control-flow bodies on the
  same line as their condition.
- Use snake_case for modules, functions, methods, parameters and variables.
  Use PascalCase for classes and UPPER_SNAKE_CASE for module/class constants,
  protocol values, sizes and address tables.
- Store ordinary instance state as `self.name`, without `m_` or trailing
  underscores. Use a leading underscore for internal helpers where appropriate;
  preserve existing private fields and framework override names.
- Write identifiers, comments, docstrings, UI text and technical messages in
  English. Preserve required Qt and library names such as `closeEvent` and
  `setUpClass` rather than renaming their API.
- Leave two blank lines between top-level functions/classes and one between
  methods. Group related initialization, validation, transfer and reporting
  steps with blank lines inside functions.
- Prefer direct control flow, early validation and focused helper methods.
  Keep parsing, validation, device communication and reporting as distinct
  steps; avoid speculative wrappers and unnecessary inheritance.
- Use `@staticmethod` for class helpers that need no instance state; use module
  functions for independent shared helpers. Keep classes for related state and
  behaviour rather than grouping unrelated utility functions.
- Prefer double-quoted strings and f-strings for formatted text. Keep binary
  protocol values as `bytes` or `bytearray`, distinct from decoded text, and
  express hardware addresses, masks and protocol bytes in hexadecimal.
- Keep tables and long argument lists readable, with one entry or argument per
  line when a construct spans several lines. Follow the project Black settings
  in `pyproject.toml`: 120-character line length and Python 3.10 target syntax.
  Black controls wrapping, trailing commas and spacing; do not imitate incidental
  formatting inconsistencies in the reference.
- Keep imports at module scope, separating standard-library, third-party and
  project imports. Use relative imports inside `src/`; preserve
  deliberate platform-conditional imports and avoid unrelated import sorting.
- Match surrounding type-annotation usage. Do not add annotations, properties,
  getters or new abstractions mechanically as part of a style cleanup.
- Use short comments to explain hardware constraints, ownership and non-obvious
  protocol decisions. Do not narrate straightforward assignments and loops.

## Markdown conventions

- Write user-facing Markdown in concise English.
- Keep the README limited to requirements, setup, starting and the emulator
  socket connection. Omit explanations of self-explanatory controls.
- Use Setup, Run and Emulator connection as README headings.
- Prefer commands, short lists and compact tables. Keep prose paragraphs to
  two or three sentences; omit explanations of obvious names and buttons.
- Document options, defaults, units, limits and behaviour needed to use or
  integrate the project. Preserve API formats, ownership rules and hardware
  constraints.
- Omit development history, exhaustive test-case lists, benchmark narratives,
  repeated caveats and implementation details without practical value.
- Keep each fact in one place and link to it. Use portable repository-relative
  links and paths instead of machine-specific absolute paths.
- Use fenced code blocks with a language identifier. Leave blank lines around
  headings, lists and code blocks. Check examples and local links after edits.

## Validation

- Review naming, error paths, logical spacing and binary ownership as well as formatting. Use Black at 120 columns with Python 3.10 target syntax.
- Test real request/response transport, negative cluster replies, interrupted transfers and progress based on acknowledgements. Integration tests use temporary firmware and EEPROM copies.
- Verify the visible Qt window and the relevant macOS and Linux behaviour. Report unverified generations and hardware operations accurately.
- Check README commands and paths. Keep protocol evidence in tests and focused code comments.
