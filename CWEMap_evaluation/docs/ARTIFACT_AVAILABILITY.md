# Artifact availability

This repository contains executable source, reproducibility utilities, configuration templates, scripts, tests and documentation. It does not bundle TreeVul/PrimeVul source datasets, the official MITRE CWE View-1000 CSV, a pinned CodeBERT checkpoint, proprietary API credentials, complete LLM triple caches or baseline prediction files. Those inputs must be obtained and licensed separately.

The CWEMap pipeline uses the supplied frozen View-1000 CSV without training-path augmentation. The preserved production engine retains its historical Option B taxonomy behavior. These are separate experiment profiles.

For every released experiment, provide a manifest describing which inputs are available, their checksums, access restrictions and exact acquisition instructions where permitted. Do not claim that unavailable inputs are public or that synthetic tests reproduce reported empirical results.
