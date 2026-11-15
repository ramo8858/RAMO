# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## SA-3-R1: reference budget and diagnostics

- Continue the unstaged SA-3 work at `48e24104bfeb1522c776b86f335f1ddbabd10497`. The operator's original SA-3 Kali run passed compile and Git whitespace, with 33 focused passes plus one skip and 1,506 full-suite passes plus two skips. The authorized APK stopped at `sa2-reference-budget`.
- Separate malformed lengths, insufficient reference bytes and true budget exhaustion. Keep bounded symbolic diagnostics with stream role, CID, ELF offset and reference counts.
- Add a separate SA-3 budget, retain the SA-2 default and all other resource ceilings, and document memory and ledger tradeoffs. Verify exact boundaries, descriptor and cleanup behavior, and the full Windows regression. The operator will rerun real-artifact acceptance on Kali.
- Reference checks now separate divergent or impossible array lengths, insufficient stream bytes, and true quota exhaustion. Array checks include fixed references before committing a read group. Diagnostics only include a reason, role, CID, ELF offset and counts. SA-3 uses 1,048,576 references per stream plus 1,310,720 per artifact. SA-2 keeps 524,288 per stream, and its successful synthetic ledger matched `48e2410` exactly.
- An isolated Windows allocation probe estimated 471 MiB for reference objects alone at the SA-3 artifact ceiling. The existing 16 MiB snapshot read cap, the 256 MiB ledger cap and the separate Instance and pool ceilings remain in force. [SA-3-R1 acceptance and measurements](docs/DART_AOT_SEMANTICS.md#sa-3-r1-reference-limits-and-diagnostics).
- Windows Python 3.14.6 passed compileall, 38 focused tests with one skip, full discovery with 1,477 passes and 36 skips, and Git whitespace. The Kali command blocks passed Bash syntax checks and the embedded summary passed Python compilation. The authorized APK result and real peak memory remain pending Kali.

## SA-3: private Dart AOT function and ARM64 recovery

- Start with clean `main` at `48e24104bfeb1522c776b86f335f1ddbabd10497`. Reuse the SA-0 descriptor transaction, the SA-1 table reader and the SA-2 allocation/fill parser. Keep SA-2's default evidence compatible with its accepted Kali ledger.
- Extend the private reader with source-pinned Closure and narrowly supported fills. Validate Function code indices and Code ownership against retained table rows, then read only bounded executable intervals on the verified descriptor.
- Add an optional, operator-provisioned Capstone adapter, a bounded instruction witness and an independent comparison against the original ELF and prior ledgers. Keep raw content in Kali and preserve production behavior.
- Run focused, targeted and full regressions on Windows. Give exact manual Kali acceptance and optional dependency commands, then verify the unstaged patch against the approved baseline.
- Operator-supplied SA-2 Kali acceptance covered 1,495 tests (one skipped), 122,275 object records, 25,092 Functions, 25,738 Code records, 31,786 strings and 1,783,976 additional reads. The Isolate fill stop at CID 57, ELF offset 1,765,905, was the accepted baseline.
- SA-3 reads the six ordered Closure references and keeps existing SA-2 output compatible. It adds typed Class and Library owner resolution, ObjectPool storage and reset behavior, and source-backed Function index to Code and executable table joins. Unsupported fills still stop at their exact boundary, and speculative PP associations remain unresolved.
- The synthetic APK recovered 19 objects and six Function records, including five resolved names, one owned and one shared function attributed to the same retained row. Two intervals yielded 44 executable bytes, 11 words and eight instruction-class witnesses. The independent comparator matched the original bytes and rejected modified Code, pool or instruction evidence. Real-artifact acceptance and timing are pending Kali. Capstone 5.0.6 and external objdump were unavailable for execution on Windows; their invocation is explicit and optional. [Kali acceptance](docs/DART_AOT_SEMANTICS.md#sa-3-private-function-code-and-arm64-analysis).
- Windows Python 3.14.6: compileall, 34 focused cases (1 skipped), 814 targeted regression cases (35 skipped), full discovery of 1,508 cases (36 skipped), and Git whitespace passed. Bash syntax checks passed for the four Kali command blocks and Python compilation passed for the embedded summary script.

## SA-2: private Dart AOT object recovery

- Start at `3316d4ad751cb12b12979912f6d0676807551aec` with a clean index and working tree. Operator-supplied SA-1 Kali acceptance matched both instruction tables and first allocation records with 865,121 additional read bytes and 1,486 passes, one skip.
- Trace the pinned SDK allocation dispatch, fill order and reference encoding. Recover actual supported records only after a fully accounted allocation pass. Stop at an unsupported record and preserve the first blocker coordinate. Keep the existing descriptor and cleanup transaction and all production behavior.
- Review pinned AOTopsy source as an optional differential oracle. Implement an independent byte-witness comparison and use synthetic fixtures for allocation, fill, reference, privacy, budget and cleanup regressions. Document private Kali acceptance.
- The private reader consumed 123 additional bytes on the synthetic APK. VM and isolate recovered 4 and 6 records respectively, including 3 strings with 7 bytes of payload in total, 10 resolved edges and 35 unresolved edges to runtime base slots. The independent comparison matched payload bytes and serialized references and rejected changed witnesses.
- Stop each affected stream at the first unsupported allocation or fill and retain only validated preceding evidence. A full allocation pass is required for the fill boundary. Roots, object pool, deferred units, code ownership joins and typed-target validation are outside this milestone. Runtime profile status remains `CANDIDATE_UNVERIFIED`. The CLI keeps raw values in an exclusive private ledger.
- A regression run exposed a timestamp-sensitive SA-0 assertion: two independently created ZIP files can have different DOS timestamps and APK digests. SA-0 and SA-2 now compare repeated reads of the same synthetic APK and retain their digest and mutation checks.
- A Windows discovery rerun hit a sharing violation during cleanup of an existing subprocess fixture's marker file. The fixture passed alone and in the expanded regression group. Runtime containment code and the subprocess fixture were left untouched.
- Windows Python 3.14.6 verification covers compileall, 21 focused cases, 801 targeted regression cases (34 skipped), full discovery of 1,495 cases (35 skipped), and Git whitespace. Real-artifact SA-2 acceptance and measurements are pending the operator's run in Kali. AOTopsy was reviewed at the pinned revision without installation or execution. [Kali commands and limitations](docs/DART_AOT_SEMANTICS.md#sa-2-private-object-recovery).

## SA-1: private Dart 3.6 instruction tables and first allocation

- Start at `be5163714df447abe5fb1417290051f8ddfe37de` with a clean tree and index. The operator independently accepted SA-0 on Kali with 1,479 passes and one skip, both snapshot prefixes, and 278 prefix-read bytes. Keep the candidate status and production boundaries.
- Verify the pinned ARM64 image container, entry rows, and first canonical String allocation grammar, including the difference between VM and isolate layouts. Give SA-1 a separate bounded read/work policy, reuse the SA-0 transaction and preserve original SA-0 output.
- Compare the same authorized APK against both private ledgers and a separately written source-derived reader. Run synthetic adversarial and full regressions. Keep outputs private and stop before staging or independent Kali approval.
- Decoded both synthetic instruction tables and each canonical String allocation record on the shared verified descriptor. Each table held three rows, two retained Code indices and two stack-map frames. The allocations covered reference intervals 5–6 and 9–10. SA-1 read 174 additional bytes. The separate standard-library comparator matched the synthetic APK and rejected tampered metadata. Source-backed unknowns and Kali commands are in `docs/DART_AOT_SEMANTICS.md`.
- Windows Python 3.14.6: compileall, 13 focused tests, 190 targeted regressions (6 skipped), and 1,487 full discovery cases (35 skipped) passed. The first focused run exposed an incorrect expected byte count and an incorrectly encoded unsupported CID in synthetic tests; corrected both. The guest refused the read-only SSH connectivity probe. Real-artifact SA-1 and independent comparison remain pending on Kali.

## SA-0: private Dart 3.6 clustered snapshot prefix

- Start from `2c7daedd55bc167bcda6b1bf55e8646769cd7997` with a clean index and working tree. Preserve RC-1, FL-6 and rule behavior. Audit reusable Native and DEX boundaries and verify the Dart 3.6 source pin and candidate grammar.
- Implement a private, dependency-free evaluator for one compressed-pointer Android ARM64 `libapp.so`. Reuse snapshot capture, physical ZIP selection, CRC verification, ELF profile checks and the same descriptor. Read fixed-size metadata only, cap additional reads at 512 bytes, and publish after integrity checks and cleanup.
- Exercise known source-derived encodings and negative fixtures. Document the limited claim, compare tools, define SA-1 through SA-6, and give Kali-only commands to correlate the existing artifact with its private FL-5B ledger.
- Recalculated the expected format ID from the 15 upstream files and matched the exact Dart 3.6.0 and engine-pinned serializer blob. The private proof reads both declared object prefixes and the first allocation tag without parsing objects or following the declared table offset. Prefer a hybrid design and evaluate pinned AOTopsy metadata and Capstone instruction decoding in later milestones. No external analyzers were installed or run.
- Windows Python 3.14.6 passed compileall, six new focused tests, 183 wider regressions (six skipped), and 1,480 full discovery cases (35 skipped). The documented comparison passed on a synthetic APK with nine and ten prefix bytes, 273 additional bytes read, and all four structural image headers matching. Earlier focused runs exposed incorrect hand-encoded test vectors; the corrected vectors use the pinned unsigned or signed writer as applicable. The new evaluator has not been run against the private APK in Kali.

## RC-1: case-distinct resource extraction review

- Start at `05c5bf17cd963d54c2db2f87c7d3ca3032380fc3` with a clean working tree and index. Trace ZIP destination classification, scanner dispatch, workspace and source health through report publication.
- Verify tool destination behavior against versioned sources. Keep the production guard unless an authoritative physical ZIP entry can be attributed to independently verified tool output through the transformations used by the supported versions.
- Exercise missing and overwritten tool output models, audit and cleanup failures, independent Native and Flutter coverage, report privacy and actual `--out` placement with synthetic fixtures. Document an offline Kali procedure using the existing authorized APK and prior FL-6 report.
- Decision: keep the existing production guard. ZIP metadata identifies distinct physical records. The legacy layout only sees the surviving tree, while JADX 1.5.5 can rename resources and Apktool 2.12.1 can copy them even when resource decoding is disabled. A case-sensitive destination, successful exit and workspace audit do not attest to one-to-one mapping or preserve a history of writes. The validated Native ELF and Flutter AOT paths remain available. The console output root label is a privacy projection of the actual CLI destination.
- Windows Python 3.14.6: compileall and whitespace checks passed. RC-1 focused tests passed all 19. The wider regression ran 274 (253 passed, 21 skipped), and full discovery ran 1,474 (1,439 passed, 35 skipped). Four new test methods cover FL-6 parity, audit/cleanup failures and CLI placement. The zero-exit tool simulation also covers missing output. Three documented shell and Python snippets passed syntax checks and the Python snippets ran against synthetic evidence and mocked tools. Live isolated JADX/Apktool measurements and RC-1 comparison against the private FL-6 report remain for independent Kali acceptance.

## FL-6: opt-in production Dart AOT structural reporting

- Start at `61b8741a467893f9122849d8f29e13bea8ec3ce7` with a clean worktree and index. Operator-supplied FL-5B Kali evidence includes 26 focused cases, 1,463 discovery cases with one skip, and a real ARM64 comparison of four image headers with compressed pointers and 422 probe bytes. Build provenance remains unverified.
- Reuse the authoritative Native materialization descriptor, exact ZIP name observation, ELF parse and integrity stamp. Charge AOT reads to existing per-file and batch limits and reserve the existing Native, Flutter indicator and engine capacity before spending additional read bytes. Discard structural data after a payload or scan workspace cleanup failure.
- Publish a versioned additive structural section under existing opt-in Flutter reports. Keep candidate status and byte coverage distinct. Preserve scoped provenance and symbolic reasons without raw data, SDK attribution or scored findings.
- Verify production and report contracts with synthetic APKs, benchmark paired opt-in scans, and document a Kali-only comparison against the previous private ledger. Real FL-6 acceptance remains a separate check.
- Windows Python 3.14.6 passed compilation, 50 focused Flutter/AOT cases, 1,013 Native/ELF/Flutter/APK/rule/reporting regressions with three skips, and full discovery of 1,470 cases with 35 skips. Whitespace checks passed. A private synthetic scanner comparison reproduced all four image rows against the evaluator. The focused run initially flagged the new public format identifier against a legacy privacy assertion. The updated assertion verifies the pinned public identifier and still checks that private text and paths are absent.
- Synthetic Native benchmark with FL-1 enabled and identical inputs used 11 alternating pairs after warm-up. Median paired AOT overhead was 0.16 ms, with 422 additional probe bytes. Single-run Python allocation peaks were 156,136 bytes without AOT and 156,616 bytes with AOT. These are not process RSS or full-scan measurements. FL-6 real-APK production acceptance remains pending on Kali.

## FL-5B: private Dart 3.6 Android ARM64 image inspection

- Start at `a238f77c4e104945cdbad2826350a1ff31d9616a` with a clean worktree and index. Independent baseline Kali discovery passed 1,455 cases with one skip.
- Reproduce the public Dart 3.6.0 and Flutter 3.27.0 engine Dart pin format identifier. Treat the supplied real-artifact ELF and snapshot header observations as corroboration of the outer format. Build provenance and new image checks require separate evidence.
- Register a distinct ARM64 product candidate and inspect four bounded image headers on the same materialization descriptor. Retain the Dart 3.7.0 candidate, existing byte budgets, source identity and cleanup gates. Keep the evaluation and the new result private.
- Add synthetic positive and adversarial tests and document a Kali-only independent comparison. Keep all private fixture paths, artifact hashes and fixture-specific extents outside the repository and patch.
- The Dart 3.6 profile reads two unsigned 64-bit words from each of four image headers after validating the complete symbols and their file-backed mappings. The synthetic ARM64 fixture consumed 422 probe bytes. The separate comparison procedure matched all four synthetic images. The Dart 3.7.0 outer compatibility checks retain their existing behavior.
- Windows Python 3.14.6 passed `compileall`, 26 focused cases, full discovery of 1,463 cases with 35 skips, and `git diff --check`. An earlier buffered full invocation was stopped after the independently launched unbuffered full suite passed. The guest SSH endpoint refused the connection. Real FL-5B image and feature checks remain pending on Kali, and the profile remains `CANDIDATE_UNVERIFIED`.

## FL-5: real Dart AOT validation gate

- Start at `50ad61f931c2e4d4f8a96ad2f8776b9dc8f315b8` with a clean worktree and index. FL-4 independent Kali discovery ran 1,448 cases with one skip.
- Check provisioned SDKs and designated fixture locations without opening private APK collections. Keep artifact and build-ledger data in Kali-only storage.
- Add a private evaluation runner for an explicitly authorized APK and ABI. Reuse snapshot capture, preflight, authoritative materialization and the FL-4 probe. Record bounded evidence after cleanup and compare it with separately captured build-side ELF data. An evaluation result does not promote a compatibility profile.
- Document pinned release fixture creation, build-side ELF comparison, negative controls and the per-ABI gate. Proceed to FL-5B only after reproducible real-artifact agreement. Keep scanner, rules, report contracts and existing analysis budgets intact.
- Real-artifact verification is BLOCKED. No authorized fixture with independent build records was identified. Flutter and Dart were absent from the configured Windows tool paths. Kali's host-only SSH endpoint refused the connection and the guest was no longer running at the final host check. The ELF64 Android profile remains `CANDIDATE_UNVERIFIED`; FL-5B remains gated.
- The private evaluator records exact-ABI hashes, allowed snapshot symbol names, file-backed offsets and symbolic probe results after cleanup. It retains the existing Native aggregate byte ceiling for probe and additional ELF work. APK hashing separately uses the existing APK size limit. The runbook gives the pinned build steps and independent `readelf` and fixed-header comparison procedure. It includes a different-release or debug control and an obfuscated release control.
- Windows validation passed `compileall`, 19 focused FL-4/FL-5 cases, 833 Native/ELF/Flutter/APK/scanner/registry cases with 3 skips, full discovery of 1,456 cases with 35 skips, and `git diff --check`. These synthetic results establish the evaluation workflow. Real release compatibility, authentic stripping and obfuscation behavior, and FL-5B image checks remain unverified on Kali.

## FL-4: private Dart AOT structural compatibility

- Start at `fcd1bfaeb7e396388730236df9cabd96236db004` with a clean worktree and index. FL-3 independent Kali discovery ran 1,437 cases with one skip.
- Document pinned Dart VM, ELF writer, version generator and Flutter engine build sources. Recompute source snapshot identifiers and distinguish source-derived profile expectations from real artifact validation.
- Add a private descriptor probe and a synthetic evaluation suite. Reuse authoritative Native materialization, ELF dynamic symbols and virtual-address mapping. Validate the legacy four-symbol layout and two clustered data headers for one explicit Dart 3.7.0 product profile. Record instruction ranges without reading their payloads. Use symbolic failures and discard results after failed integrity or cleanup.
- Preserve Native and Flutter production contracts. Keep FL-4 disconnected from the scanner, rules and public reports. Bound optional reads to 512 bytes per artifact and 4 KiB per batch inside existing ELF read limits. Keep compatible synthetic observations `CANDIDATE_UNVERIFIED` until real authorized release fixtures are validated.
- The candidate covers little-endian ELF64 AArch64 and x86-64 product builds with Android pointer compression. ELF32 is explicitly unsupported by this probe. The compatibility matrix records Dart 2.19.6, Dart 3.7.0 and the later VM-isolate removal commit, including source-recomputed hashes and independent Flutter build-chain references where available.
- Windows 11 / Python 3.14.6: `compileall`, 11 focused FL-4 cases, 826 Native/ELF/Flutter/APK cases with 3 skips, full discovery of 1,448 cases with 35 skips, and `git diff --check` passed. The earlier full run hit the existing runtime output-versus-CPU timing test. Its isolated rerun and the final full suite passed. A synthetic ARM64 candidate read 860 ELF bytes plus 414 probe bytes. Independent Kali verification and real authorized release fixtures remain pending.

## FL-3: opt-in Flutter analysis in production reports

- Start at `3addf1f31017174b4f6671331983eddb2104005c` with a clean worktree and index. FL-2 independent Kali discovery ran 1,420 cases with one skip.
- Add `--flutter` and `--flutter-engine-catalog PATH`. The catalog requires explicit opt-in, is read once before scans and must be a stable bounded local regular file. The operator supplies trusted provenance. Missing catalogs perform no engine digest reads. Invalid supplied catalogs fail as a CLI configuration error.
- Reuse the private APK snapshot, preflight callbacks, authoritative Native descriptor and post-materialization-cleanup results. Feed accepted FL-1 spans through the FL-2 classifier. Preserve the 43-rule registry, findings, evidence viewers, Native health and all existing analyzer budgets.
- Extend `native_analysis` with an optional versioned `flutter_analysis` section shared by JSON, HTML and TXT. Omit the extension when disabled or when authoritative evidence shows no Flutter signals. Keep metadata-only observations out of scored findings. Preserve physical ordinals and ZIP offsets, ABI and span locations while capping display rows. Project asset counts and manifest names without exposing arbitrary asset names. Use only recognized ABI labels in new public evidence paths.
- Keep the existing workspace context and snapshot/preflight order. Publish the Flutter projection only after Native payload and scan workspace cleanup. If external tools produce no decompiled content, Flutter-relevant opt-in scans can still report verified evidence with a partial scan state. Resource and runtime containment failures retain their blocking behavior.
- Windows 11 / Python 3.14.6: `compileall`, CLI `--help`, 17 focused FL-3 cases, 34 FL-1/FL-2 cases, and `git diff --check` passed. The grouped Native/ELF/APK/Flutter-packaging/rule/reporting regressions ran 979 cases with 3 skips. The combined FL-3 and APK snapshot suite ran 120 cases with 8 skips. Full discovery ran 1,437 cases with 35 skips. Existing scope tests caught two intermediate design choices, a direct packaging type dependency in the scanner and replacement of the original workspace context. The final code preserves both boundaries.
- The synthetic CLI returned 0 and produced TXT, HTML and JSON with HTTP and credential review, an HTTPS observation and one offline engine match. External tools and runtime containment were test doubles. Independent Kali FL-3 acceptance and a real authorized Flutter corpus evaluation remain pending.

## FL-2: private Flutter review and verified engine identity

- Start at `08d7be71789ed9ef0536e40b4bc7087a27359710` with a clean worktree and index. FL-1 independent Kali acceptance reported 1,404 discovery cases with one skip. Keep FL-2 internal and opt-in.
- Classify exact accepted FL-1 spans by category. HTTPS is an informational observation. HTTP and credential markers are low-confidence review items. Group by category across ABIs and retain every accepted physical location without inferring that the strings or their owners are identical. An empty or unsupported result stays unknown. Partial and invalid evidence cannot imply complete coverage. No production rule IDs, findings, remediation or standards mappings are introduced.
- Accept a bounded, strict, versioned local reference document. Require a complete SHA-256 match against the same authoritative materialization descriptor, exact canonical ZIP naming, compatible ELF/Android ABI and any reference Build ID. Treat reference provenance as an operator trust decision. Hash only inside existing Native read capacity after reserving later Native and FL-1 reads. Charge failed reads and discard a pending match if integrity or cleanup fails.
- Reference format v1 is a UTF-8 JSON object with `format_version` and `records`. Each record contains `sha256`, `size_bytes`, `abi`, `engine_revision` and optional `build_id`. The parser rejects duplicates and unsupported fields or versions and sorts records by digest. The ceiling is 512 KiB and 1,024 records. There is no bundled reference catalog. Hashing uses at most 256 KiB per read, 64 MiB per engine and 128 MiB per batch, within remaining Native capacity. The full descriptor read rechecks CRC32, size and modification metadata. Match publication requires successful cleanup.
- A synthetic 8 MiB engine match added a median 5.77 ms across seven paired Windows runs with the matcher disabled and enabled. This is a local measurement with a warmed snapshot, not a corpus or Kali performance result. FL-3 still needs a trusted catalog provenance and update policy, coverage-aware rule and reporting contracts, and contextual false-positive evaluation.
- Windows 11 / Python 3.14.6: `compileall` and `git diff --check` passed. The focused suite passed 16 cases. Native, ELF, Flutter, APK and rule regressions ran 927 cases with 3 skips. Full discovery ran 1,420 cases with 35 skips. A materialization regression caught a proposed new payload field during development. The final implementation uses an opt-in boolean observation and retains the existing payload model. Independent Kali FL-2 verification is pending.

## FL-1: bounded Flutter static evidence

- Start at `f3f238d86326551027259cf9ef249ba8b19c686a` with a clean worktree and index. Keep both evidence paths opt-in and internal. Production scanning, rules, Native engine analysis and report schemas retain their existing behavior.
- Build an asset metadata inventory in physical ZIP order. Publish it only after complete APK preflight and reconciliation of retained physical records. Bound retained names and directory alias accounting. Record exact manifest presence without opening any asset payload.
- Inspect file-backed read-only `PT_LOAD` ranges in canonical `libapp.so` candidates through the authoritative materialization descriptor. Require a supported matching ELF ABI. Publish only offsets, lengths and categories after materialization cleanup. The classification does not establish ownership, Dart semantics or vulnerability status.
- Bound individual reads, ranges, files, batch bytes and retained indicators. Preserve physical Native processing order and reserve the existing ELF read capacity for subsequent eligible Native candidates before charging Flutter reads. Preserve coverage gaps from omitted entries, skipped analysis, integrity failures and cleanup failures.
- Asset limits are 256 file records, 1,024 UTF-8 bytes and 32 components per path, and 1,024 directory prefix claims. File sizes are declared ZIP metadata. Manifest names can be observed outside the retained file rows. A known case or Unicode directory alias withholds the asset result, while bounded accounting that stops early marks coverage partial. APK preflight rejection or a detected input change produces no inventory.
- Evidence limits are 64 KiB per read, 256 KiB per range, 1 MiB per file, 4 MiB per batch, 512 bytes per printable run, and 128 indicators per file or 512 per batch. Flutter reads are included in the existing Native read ceiling and measured separately from structural ELF reads. Earlier candidates can exhaust Native capacity. An eligible unpaired `libapp.so` can contribute indicators while packaging remains partial. `Observed` describes the selected ranges only.
- A synthetic 256 KiB range containing one oversized run took a median of 30.92 ms over seven Windows reads. The isolated evidence call peaked at 134.45 KiB of Python allocations in `tracemalloc`. This excludes APK materialization, ELF parsing and process RSS.
- Windows 11 / Python 3.14.6: `compileall`, 18 focused cases, 775 Native, ELF and APK compatibility cases with 3 skips, 1,404 full discovery cases with 35 skips, and `git diff --check` passed. The final suites use synthetic APK, ZIP and ELF fixtures. Independent Kali verification remains pending.

## DEX-3C2: synthetic WebView debugging detection from accepted Java

- Start at `16f42c256a145d986bd07a07e50ae922ccdbea07` with a clean worktree and index. Share the existing `V6-WEBVIEW-DEBUGGING` pattern, line matching, metadata and 20-per-file / 40-total evidence caps. Keep the production rule's input, full-line snippets and behavior. The pattern is case-insensitive and line-based. A literal `true` is required. Some inline comments and string literals can match the legacy lexical search.
- Add a private, test-only DEX-3B consumer and preview. Stream strict UTF-8 lines from each bounded file, keep only opaque IDs and line numbers for matches, and return the bounded integer required by DEX-3B. Publish a preview only after the handoff commits. Keep logical IDs out of filesystem evidence paths. The preview treats recovered Java coverage as PARTIAL and app ownership as unverified. A match yields the existing REVIEW outcome. No match yields UNKNOWN.
- The preview enforces 20 matches per file and 40 across the batch, then drains verified evidence without further matching. Its cooperative deadline starts before evaluation and is checked during line iteration. Legacy search retains its existing limit order, including the per-file break taking precedence when both limits are reached on one hit.
- Verify lexical parity and transactional behavior with synthetic Java, DEX and fake JADX. Test output quarantine, rollback, deadlines, budgets and privacy. DEX-3C1 sandboxing and DEX-3D production reporting are deferred.
- Windows 11 / Python 3.14.6: `compileall` exit 0, focused preview 10 cases exit 0, grouped DEX/runtime/rule/health regressions 279 cases with 24 skips exit 0, and full discovery 1,385 cases with 35 skips exit 0. The first grouped run failed the existing timing-sensitive output-versus-CPU precedence test. Its isolated rerun and both subsequent suites passed. A 240-case synthetic comparison of `search_text_files` matched the approved baseline.
- Independent Kali validation reported before final review corrections: 10 focused cases and 279 regression cases passed. Full discovery passed with 1,385 cases and one skip.
- Final review restores the legacy guard for empty or `None` text reader results. Preview coverage remains PARTIAL even when every delivered file was searched. Production `SourceResult` validation requires at least one failed or skipped item for PARTIAL. A private preview coverage record expresses this scope limitation while counting only delivered files actually skipped by the evidence cap. The production validation contract remains in force.
- Final review on Windows: `compileall`, 11 focused cases, 301 regression cases with 24 skips, full discovery of 1,386 cases with 35 skips, and `git diff --check` all exited 0. The independent Kali results above precede these corrections.

## DEX-3B: private Java evidence handoff

- Baseline `19c664f35c0df63f4e52e8b7c512fc2372fd5bed`; start with a clean worktree and index. Keep the DEX-2C selection predicate as the single source of the optional accepted-file ledger. Bind each file and its directory chain to the verified DEX identity and the originally inspected raw bytes.
- The private `_evaluate_dex_jadx_with_evidence(snapshot, consumer, trusted_offline_environment=True, ...)` returns the evaluation summary and a separate transaction result. The synchronous consumer receives `(physical DEX ordinal, file number)` and unmodified bytes in deterministic relative-path order. It must consume every item and return a nonnegative 31-bit integer per DEX. The ledger shares the authoritative DEX record and digest, and each entry keeps its exact original target, relative output path, raw size, raw digest and filesystem identity. It never joins the public result.
- The reader requires POSIX descriptor-relative `open` and `stat`, no-follow directory and file opens, and nonblocking file opens. It verifies the rooted directory chain, file device/inode, type, ownership, mode, single-link count, size, modification metadata and SHA-256 before delivery. It checks names after the read and rechecks accepted metadata after the callback. A callback exit closes the iterator. Any trust, budget, consumer or cleanup failure discards all pending consumer values. Values commit only after the probe, per-DEX workspaces and DEX-1 materialization context close successfully.
- Charge the second read separately from inspection. Its ceilings are 4 MiB per file, 128 MiB per DEX, 256 MiB and 16,000 files per batch, subject to the existing lower batch options and deadline. Read one file at a time. Raw fingerprints used by `same_tree` retain their values and are excluded from dataclass serialization. The evaluator emits no source, physical path or callback exception text.
- Treat Java and its output tree as untrusted. The callback is cooperative in-process code. It can retain bytes or cause side effects if it violates its contract, and a deadline check cannot interrupt blocked callback code. Acceptance establishes the DEX-2C lexical attribution for the observed tree. App ownership, semantic equivalence and complete class or method coverage remain unverified. Production rule dispatch and an enforced filesystem, network and subprocess sandbox are outside DEX-3B.
- Windows 11 / Python 3.14.6: `compileall` exit 0; focused DEX-3B 21 cases with 3 skips; DEX-1, DEX-2, runtime containment, resource and workspace regressions 177 cases with 21 skips; full discovery 1,369 cases with 35 skips. All test commands exited 0. The focused skips cover the native no-follow race, POSIX FIFO and Windows symbolic-link privilege. The hard-link replacement case ran. `git diff --check` exited 0. Independent Kali validation is pending.
- Independent Kali validation from `/media/sf_RAMO-Work/ramo`, with `PYTHONPATH=/media/sf_RAMO-Work` exported. Use the synthetic suite to exercise the native descriptor reader and retain the existing offline-evaluation conditions. The Windows tests use a descriptor model and do not establish the native POSIX behavior.

  ```bash
  python3 -m compileall -q .
  python3 -B -m unittest -v ramo.tests.test_dex_java_evidence
  python3 -B -m unittest ramo.tests.test_dex_1 ramo.tests.test_dex_2 ramo.tests.test_runtime_containment ramo.tests.test_resource_limits ramo.tests.test_workspace
  python3 -B -m unittest discover -s tests
  git diff --check
  ```

### DEX-3B1: fail-closed multi-DEX rollback

- Reproduced against uncommitted DEX-3B before changing the evaluator. DEX 1 delivered accepted Java. Both a simulated crash and an execution failure on DEX 2 had `coverage=unavailable`. The regression exited 1 with two failing subtests because both incorrectly returned `committed` with `((0, 7),)`.
- A DEX advances the private transaction only if it stages a value for its physical ordinal after accepted evidence is consumed and its workspace exits successfully and is confirmed absent, or if the verified class inventory explicitly has no definitions. A valid archive with no canonical DEX and no rejected DEX inventory returns `no-evidence`; a rejected batch fails. Other outcomes roll back all pending values, stop later submissions and retain the sanitized reason for the failure. A class-bearing DEX with no usable Java fails even on exit 0. Exit 3 can stage a value if DEX-2C accepts Java and the handoff and cleanup succeed.
- The transaction publishes its values after the DEX-1 materialization context closes. The public evaluator without a consumer keeps its existing outcome and coverage policy. No change to the evidence limits, attribution, privacy boundary or production pipeline.
- Windows verification after the fix: `compileall` exit 0; DEX-3B focused 27 cases with 3 skips, exit 0; DEX-1, DEX-2, runtime containment, resource and workspace 177 cases with 21 skips, exit 0. Coverage includes inventory I/O, invalid DEX SHA-1, empty and incomplete Java, workspace and resource rejection, consumer and cleanup failures, verified classless DEX, and commit after cleanup with accepted exit-3 Java. The first full run exited 1 on a Windows sharing violation during temporary-directory cleanup in `test_diagnostic_tail_is_byte_bounded`. The isolated test and the full rerun passed with exit 0; full discovery ran 1,375 cases with 35 skips. `git diff --check` exited 0. Use the DEX-3B Kali commands above for independent validation.

## Accepted plan: DEX-2 bounded DEX-only JADX evaluation

### DEX-2C partial Java recovery

- Start from `8542a95` with the unstaged DEX-2 through DEX-2B work preserved. The independent Kali run submitted one verified DEX (ordinal 13, 5,121,472 bytes), with 557 source filename groups, 93 source directory groups and name repair enabled. JADX 1.5.5 returned exit 3 with 14 errors in about eight seconds. The inspector discarded the Java summary on the first actual output collision, the package-directory prefix pair `m0` and `M0`. Cleanup succeeded.
- Before selection, perform the full workspace audit, with hard-link rejection enabled for the internal JADX workspace. Retain the no-follow and file identity checks and charge every observed Java file to the existing limits, including files later excluded. Unsafe objects, file/directory conflicts, exact duplicate declarations, unparseable ambiguous declarations and budget violations remain fatal.
- Build separate bounded NFC/casefold indexes for actual paths and top-level declaration paths. In the selection pass, quarantine all descendants of a conflicting prefix, both members of file aliases, and file/declaration mismatches. Follow the linked normalized identities to exclude related files. Prefix membership and linked identities determine the result independently of enumeration order.
- Accept only complete, unflagged Java with identical physical-relative and declared paths and one exact original DEX target with a unique normalized full key. Record observed and accepted file/byte totals, actual path and declaration alias groups, quarantined files, ambiguous source matches, unmapped declarations, incomplete files, missing paths and expected paths without accepted output. Zero-exit counts describe the process. Usable-output counts require at least one accepted file. A recovered subset is partial, and a zero-accepted run has an explicit rejection or unavailable status.
- Acceptance is scoped to the inspected final tree and the supported lexical identity model. It does not prove historical write exclusivity, semantic equivalence to bytecode or full class coverage. The evaluator returns sanitized counts and removes the workspace. Production, DEX-1, DEX-2A source rename policy and DEX-2B JVM setup remain outside the change.
- Windows 11 / Python 3.14.6: compileall exited 0, DEX-2 through DEX-2C ran 43 tests (2 skipped), DEX-1 ran 36 (1 skipped), runtime/resource/workspace ran 98 (18 skipped), and full discovery ran 1,348 (32 skipped), all exit 0. A projected case-sensitive directory view exercised `m0`/`M0` and `A.java`/`a.java` on Windows in both enumeration orders. A fake JADX subprocess exercised NFC recovery with exit 3, fatal filesystem/budget failures, attribution, privacy and cleanup. The real Linux process-group and symlink cases remain part of the independent Kali run.

### DEX-2B JVM temporary directory initialization

- The independent Kali DEX-2A run verified and submitted one DEX with 557 filename alias groups, 93 directory alias groups and name repair enabled. JADX 1.5.5 exited 1 with zero Java files. The JVM reported a missing `java.io.tmpdir`, and JADX failed to create its temporary directory. `JAVA_TOOL_OPTIONS` passed relative `user.home` and `java.io.tmpdir` values.
- Before version probing or decompilation, create `tool/tmp` with owner-only permissions inside the private workspace and include it in the existing directory identity checks. Use absolute, HotSpot-quoted paths for `user.home` (`tool`) and `java.io.tmpdir` (`tool/tmp`). Preserve `HOME`, `TMPDIR`, the JADX config/cache/temp locations, containment and cleanup. JVM startup diagnostics stay in the existing bounded private capture.
- Windows 11 / Python 3.14.6: compileall exited 0, DEX-2/2A/2B ran 38 tests (2 skipped), runtime/resource/workspace ran 98 (18 skipped), and full discovery ran 1,343 (32 skipped), all exit 0. The synthetic OpenJDK subprocess created a temporary directory under a path containing spaces and apostrophes. Fake JADX probe/decompilation tests covered cleanup after success and failure, path privacy and rejection of a replaced temp directory. The later Kali run reached decompilation and hit the output collision recorded under DEX-2C.

### DEX-2A case-aliased source classes

- Start from HEAD `8542a95` and the unstaged DEX-2 tree. The independent Kali DEX-2 focused suite (25 tests), security regression (204 tests), full suite (1,330 tests, one skipped), compile and whitespace checks passed. The authorized APK was blocked before JADX because the strict output destination index was also used for predicted source names, while `--rename-flags none` disabled CLI name repair. The earlier encounter counts do not give unique collision-group counts, and previous JADX experiments used other options.
- For prepared DEX classes, retain exact spelling and count each normalized full filename or directory-prefix key once when it has distinct spellings. The index still rejects exact class duplicates, including across DEX files, and file/directory conflicts. It caps normalized claims and exact file identities at 80,000 each. Alias keys are a subset of normalized claims. Report path-free counts for the batch and each prepared DEX. Batch counts deduplicate across inputs and may include aliases across independent workspaces. Counts cover successfully prepared identities and are unavailable when that inventory is absent or a hard collision invalidates it.
- Use `--rename-flags all` only when a single DEX contains local aliases and its private output workspace passes exclusive case and NFC/NFD directory probes. Keep `--fs-case-sensitive` absent so that JADX 1.5.5 attempts its case-insensitive full-path repair. Other DEX runs keep `--rename-flags none`, including aliases that exist only across separate DEX files. The input SHA-256, CRC, physical attribution and output isolation stay in force.
- DEX-2A kept the actual output and top-level declaration indexes strict and rejected the DEX result on remaining output collisions or a filename/declaration mismatch. It interprets Java Unicode escapes before identifying declarations and counts self-consistent but unmapped declarations separately. An unmapped declaration may come from a rename or another tool transformation. All runs with name repair enabled have partial coverage when Java is retained. The CLI repair compares lowercased full class paths and does not guarantee NFC or package-prefix repair. A workspace probe cannot prove historical write exclusivity, and the final tree cannot establish exact descriptor provenance or rule out an overwrite before inspection.
- DEX-2A Windows verification on Python 3.14.6 exited 0 for compileall, DEX-2/2A (35 tests, 2 skipped), DEX-1/ingestion/identity (343, 12 skipped), runtime/resource/workspace (98, 18 skipped), Native/ELF/Flutter/6B7 (581), APK compatibility/SourceHealth/reporting/privacy (66), and full discovery (1,340, 32 skipped). The later Kali evaluation reached JADX and encountered the JVM startup failure recorded under DEX-2B.

### Implementation and trust boundaries

- The approved DEX-1 baseline is `8542a95` with a clean worktree and index. The opt-in API is `core.dex_jadx.evaluate_dex_jadx(snapshot, trusted_offline_environment=True, executable=..., limits=...)`. It returns `DexJadxResult` and path-free `JadxDexRun` and `JavaOutput` summaries. Scanner, SourceHealth, rules, scoring, Native and public reports are outside the integration.
- While the DEX-1 context is active, resolve class definitions through the type and string ID tables. Pin the verified bytes before launching any child. Process available DEX files sequentially in DEX-1 numeric order. Carry the original logical name, ZIP ordinal, central/local offsets, size and DEX version. Retain skip and reject reasons for missing or unusable inputs and report numbering gaps. Apply the DEX-2A policy to predicted destinations. Never use a DEX or class name as the staging filename.
- Discover a trusted installed JADX executable explicitly and require the reviewed 1.5.5 CLI version. Probe and each DEX invocation have separate owned temporary workspaces. Stage exactly one DEX by exclusive creation, compare the pinned SHA-256 and ZIP CRC, set the input to read-only on Linux, and check its identity and bytes before and after a normal exit. Pass only the staged DEX with resource decoding, user config and rename mappings disabled. Separate workspaces prevent direct destination reuse across DEX runs. A replacement environment directs conventional tool config, cache and temp files to private state. Combined stdout/stderr is captured in a bounded private memory sink, stdin is closed to input and DEX-1 descriptors are not inherited. Raw logs, paths, source text and fingerprints are omitted from the evaluation summary.
- RAMO reuses the Linux process-group monitor and its termination and reaping. It can enforce the policy on group members it observes. The launcher is still under the analyst's account and can access its filesystem and network permissions, including other private files or the original snapshot. A descendant that escapes the group and filesystem activity outside the owned tree are beyond these guarantees. Use a trusted installed launcher in an offline, externally isolated Kali environment for evaluation. Before production integration, require an explicit reviewed mode that enforces filesystem and network boundaries and accounts for escaping descendants. The evaluation opt-in is the operator's assertion, not evidence of enforcement.

### Coverage and limits

- Audit the full private tree for limits, unsafe objects and unexpected destinations. JADX 1.5.5 prepares a resources directory with its Java directory, so only the expected empty resources directory is allowed. Java inspection checks link count, file type, bounded shape, recognized markers and NFC/casefold collisions in paths and declarations. Corroborate candidate descriptor-to-file matches using exact paths and simple package/top-level declarations. Aliases, missing files, uncertain lexical shape and tool diagnostics reduce confidence. Tool exit, diagnostic counts and coverage are separate. Safe observed output can be useful after a nonzero exit. Timeout, crash, containment failures and rejected output are distinguished. A zero exit with matching outputs is still `unverified` because stock JADX supplies no complete write-once emission or method-level ledger. The API retains summaries after deleting generated files. The optional repeat compares paths and bytes without disclosing fingerprints.
- Defaults are 120 wall seconds per DEX (configurable up to 300), up to 10 seconds for the version probe, and a 600-second tool window for the batch. The existing monitor samples a 32-process limit, a 4 GiB RSS ceiling further constrained by 75% of host memory, 300 seconds of group CPU and a 1 GiB free-space floor. The JVM heap target is 1.5 GiB. These are sampled limits, and a reliable group memory peak is unavailable.
- The workspace ceiling is the staged input plus 128 MiB of Java allowance (or remaining batch allowance) and 8 MiB of tool overhead. Workspace entry cap is 24,000, and Java inspection caps are 4 MiB per file, 128 MiB per DEX, and 256 MiB and 16,000 Java files per batch. The combined log cap is 1 MiB per invocation. Reserve up to 32,000 class definitions per batch including failed attempts, 512 bytes per descriptor/destination, depth 24 and up to 80,000 collision claims per inventory or inspection index. Per-DEX limits and runtime audits also apply to jobs whose output cannot be inspected.

### Verification and next milestones

- Windows 11 / Python 3.14.6: compileall exited 0. DEX-2 ran 25 tests (2 skipped), DEX-1 plus ingestion and snapshot/Identity ran 343 (12 skipped), containment/workspace/resource limits ran 98 (18 skipped), Native/ELF/Flutter and 6B7 ran 581, and resource compatibility/SourceHealth/privacy/reporting ran 66. The final focused and full runs exited 0. Full discovery ran 1,330 tests (32 skipped). The two DEX-2 skips require Linux process groups or host symlink creation. An initial concurrent containment run hit a Windows temporary-directory sharing violation. The standalone rerun and the final full discovery passed.
- Independent Kali acceptance of the cumulative DEX-2 implementation completed. The supplied full-suite result was 1,348 tests with one skipped, and all 43 focused DEX-2 tests passed. The authorized APK yielded one verified DEX at ordinal 13. JADX 1.5.5 exited 3 and reported 14 errors. It generated 2,894 Java files. RAMO accepted 997, quarantined 1,455 and reported `partial` with reason `java-output-quarantined`. Workspace cleanup succeeded. These counts describe partial recovery in the internal evaluator. Complete security, class and method coverage remain unestablished.
- Two independent evaluations accepted the same 997 relative paths. All 997 corresponding raw Java SHA-256 hashes differed. A subsequent diagnostic found each run's private workspace path in every accepted file. Replacing only the exact run-specific path in an in-memory comparison left zero differences across the 997 accepted files. The diagnostic published neither Java source nor physical paths. This supports repeatability of the accepted subset after accounting for that known variable. It does not prove bytecode equivalence or establish that the paths occurred exclusively in comments.
- `same_observed_java_tree_by_ordinal` compares the observed relative paths and raw Java bytes through the existing fingerprint of the full observed tree, including files outside the accepted subset. It may return `false` when JADX embeds a different private workspace path in each run. The diagnostic is separate from the evaluator. Raw fingerprints and original evidence are unchanged, and the printed summaries omit fingerprints, physical workspace paths, raw Java and tool logs.
- Closure review changed documentation only. Windows 11 / Python 3.14.6: compileall exited 0, focused DEX-2 ran 43 tests (2 skipped), containment/resource/workspace ran 98 (18 skipped), and full discovery ran 1,348 (32 skipped), all exit 0. A synthetic hard-link check confirmed default byte accounting and opt-in rejection. All five new Python files preview as Git mode `100644`, and the index remains empty.
- For an optional isolated repeat from `/media/sf_RAMO-Work/ramo`:

  ```bash
  PYTHONPATH=/media/sf_RAMO-Work python3 -B -m ramo.tests.evaluate_dex_jadx \
    --trusted-offline-environment --repeat "$RAMO_AUTHORIZED_APK"
  ```

  Use an authorized Kali-local APK outside the shared folder. Compare the source alias groups with the independently counted actual output groups, and review the accepted, quarantined and unresolved counts, coverage, tool exit/errors and workspace cleanup. The evaluator returns 0 when each evaluation accepts some Java and 2 otherwise. The result cannot establish historical overwrites, a memory peak or complete class/method coverage.
- DEX-3 defers production Java/SourceHealth/rule integration, including any use of Smali. DEX-4 defers binary Manifest and resource recovery. Release readiness remains tracked privately.

## Accepted plan: DEX-1 authoritative inventory and materialization

### Baseline and scope

- Accepted baseline `93225dd` had a clean worktree and index. `core.dex_materialization.materialize_apk_dex` is a context-managed internal API for a private snapshot from `capture_apk_snapshot`. The CLI and production scanner do not call it. Native and Flutter analysis, SourceHealth, rule evaluation, report schemas and the case-distinct resource scan path retain their existing behavior.
- The API reuses full ZIP preflight on the same opened APK descriptor as materialization. The physical Central Directory walk retains the zero-based ordinal, exact name, Central Directory and local offsets, ZIP flags, method, resolved sizes and CRC. The local-header pass reconciles those values with the ordinal's ZIP metadata and derives the compressed span. Results are available only after collision and nonoverlap checks and a final snapshot metadata comparison.
- Canonical inputs are exact root-level `classes.dex` and `classesN.dex` with ASCII decimal `N >= 2` and no leading zero. Order is numeric. Archive-level duplicates and collisions follow full preflight. A standalone alias, directory masquerading as a canonical DEX, or excess canonical count rejects the DEX batch. Other normalized `.dex` suffixes count as noncanonical skips without retaining their names. Numbering gaps are flagged, and the remaining canonical members can be individually inspected.

### Budgets, validation, and limitations

- The ceilings are 32 canonical records, 128 MiB per entry and 256 MiB aggregate, applied separately to compressed input and uncompressed output. The per-entry ceiling matches Native materialization, the aggregate matches the Native ELF read budget, and the count is one quarter of Native inventory retention. Reserve declared sizes before each attempt, including attempts that fail. The same output ceiling bounds the separate DEX verification read. DEX-only Central Directory decoding is capped at 32 MiB and the existing APK size, ZIP count, expansion and aggregate limits still apply. Payload reads and decoded chunks are at most 64 KiB.
- Stored and raw DEFLATE payloads are bounded by the Central Directory span. DEX-1 checks local ZIP64 sizes, exact DEFLATE termination, exact output length and CRC. ZIP data descriptors are outside the compressed span and supply neither bounds nor checksums to DEX-1. The private temporary workspace owns the ordinal-derived files, which are created exclusively. The API exposes successful payloads by the read-only descriptor used for verification, closes them and removes outputs on context exit.
- Verify little-endian standalone DEX 035 and 037–040 using the AOSP header layout, declared length, header section and map-list extents, SHA-1 and Adler-32. Version 041, other unsupported versions and reverse-endian input produce explicit skips. The API checks header-level integrity and does not validate map items, class definitions, instruction streams, cross-DEX descriptors or APK authenticity. The caller owns the private immutable snapshot, and the workspace relies on OS isolation from other users.

### Verification and next milestones

- Windows 11 / Python 3.14.6: `python -m compileall -q .` exited 0. DEX inventory ran 12 tests, DEX materialization ran 24 (one skipped), ingestion and snapshot/Identity-2/3/4 ran 307 (11 skipped), Native/ELF/Flutter ran 581, and resource compatibility, SourceHealth, privacy, workspace and containment ran 117 (17 skipped). All exited 0. `python -B -m unittest discover -s tests` ran 1,305 tests (30 skipped), exit 0. Windows could not create real symlinks for the new destination test. The simulated reparse-point rejection passed.
- Kali independent acceptance completed on 2026-11-12: compileall exit 0; DEX-1 tests 36/36 passed; security regression 241/241 passed; full regression 1,305 tests (one skipped), exit 0. The authorized real APK test materialized one canonical classes.dex (physical ordinal 13, DEX version 037, 5,121,472 bytes) and matched the independently measured SHA-256, exit 0. The actual implementation diff was reviewed before staging.
- DEX-2 is isolated JADX plus evidence for consumed inputs and output coverage. DEX-3 is dedicated Smali input and coverage. DEX-4 is bounded binary Manifest and resource recovery. Public release readiness is outside DEX-1.

## Accepted plan: APK Case-Sensitive Resource Path Compatibility

### Baseline and failure path

- 6B6B and 6B7 are accepted at `e0b3f52`. The starting working tree and index are clean.
- `scan_apk` captures `input/source.apk` and calls `preflight_apk`. The physical Central Directory walker establishes Native identity. The later ZipInfo pass used one normalized casefolded key for every destination, rejecting ASCII case-distinct resources with `duplicate-entry-destination`.

### Design and boundaries

- In `core/ingestion.py`, distinguish exact and case-sensitive logical duplicates, separator and dot aliases, NFC and Unicode fold aliases, ASCII case-only paths, and file/directory conflicts. Keep the existing duplicate reason code. Reject conflicts where a file is a prefix of another path, including under the folded key.
- Allow a folded collision only between distinct regular files with canonical portable ASCII names under exact `res/`, with identical case-sensitive parent paths and differing basenames. Exclude Native names (including case variants of `.so`), directories, reserved device names, and unsafe components. Reject all other collision groups. Carry only an internal boolean after all metadata validation succeeds.
- Trust boundary: original APK → private snapshot → full ZIP validation → bounded authoritative Native analysis. For accepted case collisions, block both JADX and Apktool before invocation on every destination. Filesystem case sensitivity alone cannot prove that the tools preserve output identity through resource transformations. The reduced path never materializes resource paths.
- `scanner.py` sends the reduced scan to `orchestration.py`. Preserve Native coverage, mark extraction-dependent sources missing, and record `resource-case-extraction-unverified` with skipped tool runs and a partial scan. Keep extraction-dependent rules unevaluated. Normal scans retain their original tool, rule and report flow.
- Preserve snapshot ownership, physical ordinals, Native reconciliation boundaries, ZIP64 and header checks, accepted budgets, runtime containment, path privacy, the report schema, and CLI semantics.

### Verification and release status

- Windows 11 / Python 3.14.6: compileall exited 0, 439 focused tests (21 skipped) exited 0, and full discovery of 1,269 tests (29 skipped) exited 0. The 15 new tests use synthetic APKs for two- and three-way ASCII collisions, physical payload selection, Native ELF and empty inventory, alias rejection, Native collisions, special files, prefix conflicts, malformed metadata, ZIP64 and inventory limits. The scanner tests simulate overwriting output maps and verify partial HTML/JSON/TXT coverage.
- The compatibility path skips extraction even on a case-sensitive destination. It does not inspect resource payloads, binary Manifest, Java or Smali, and produces no extraction-dependent check outcomes. CLI tool discovery still requires JADX on PATH. `native_binary` can be complete for its own scope while the overall scan is partial.
- On Kali, from `/media/sf_RAMO-Work/ramo` with `PYTHONPATH=/media/sf_RAMO-Work`, run `python3 -m compileall -q .`, `python3 -B -m unittest -v ramo.tests.test_case_sensitive_resources`, and `python3 -B -m unittest discover -s tests`. Kali acceptance completed on 2026-11-12: compileall exit 0; 218 focused tests passed; 1,269 full tests passed (one skipped), exit 0. The local app-test7008-lab.apk scan exited 0 with partial_scan=True, 3/3 Native ELF libraries parsed, Flutter packaging detected, and HTML/JSON/TXT reports generated outside the shared workspace. The actual implementation diff was independently reviewed before staging.
- Public release readiness remains tracked in private issue #2 after acceptance.

## Goal

State the observable outcome in one paragraph.

## In scope

- List the exact behaviors and artifacts covered.

## Out of scope

- List adjacent work that this change will not attempt.

## Current evidence

- Name the files, reports, tests, or failures that establish the baseline.

## Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Code |  |  |
| Tests |  |  |
| Reports/docs |  |  |

## Security and privacy assumptions

- State authorization, data handling, network use, and untrusted-input assumptions.

## Design decisions

- Record important choices and rejected alternatives that affect maintainability or accuracy.

## Verification

- Positive tests:
- Negative tests:
- Regression tests:
- Performance/resource checks:
- Manual inspection, if required:

## Risks and rollback

- Describe failure modes, compatibility risks, and how to restore the previous behavior without losing user data.

## Done criteria

- List measurable acceptance conditions. Passing syntax checks alone is not sufficient.
