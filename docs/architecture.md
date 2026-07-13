# Canonical scan architecture

`webtester`, `python main.py`, and `python -m security_scanner` enter the same CLI composition root. Configuration and scope are validated before target traffic is allowed.

The scan lifecycle is:

1. build the canonical `HttpClient` and shared baseline `ScanContext`;
2. select scanner contracts from the registry/profile;
3. adapt the existing scanner function to the `Scanner` protocol;
4. execute it through `ScanEngine`, recording timing, request count, skips, and errors;
5. finalize findings once through evidence gates, stable fingerprints, and retest state;
6. evaluate CI policy against finalized findings and operational errors;
7. serialize a schema-versioned report.

`FunctionScannerAdapter` is deliberately a compatibility boundary. It preserves each existing scanner callable and its scanner-specific arguments while giving the engine one interface: metadata, `supports(context)`, and `run(context)`. Backend discovery's historical tuple return is normalized into findings plus scanner artifacts without modifying its scanner implementation or losing discovered targets.

The engine does not convert scanner errors into vulnerabilities. It keeps `scan_errors`, `skipped_scanners`, `scanner_executions`, blocked transport requests, assumptions, policy output, baseline fingerprints, and findings as separate report sections.

The remaining conditional argument construction in `main.py` is composition logic, not an alternate execution path. Moving that construction into declarative bindings is reserved for P2 so scanner behavior can continue to be changed in measured, regression-tested slices.
