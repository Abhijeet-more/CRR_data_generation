# CRR Synthetic Upstream Data Generator

This small Python project generates synthetic CSV files that simulate upstream alert feeds for the CRR Databricks project.

## Why this exists

In the CRR project, Bronze tables represent source-aligned raw feeds.  
This generator creates realistic CSV files per upstream feed, such as:

- `alerts_transaction`
- `alerts_kyc`
- `screening_matches`
- `alerts_fraud`
- `alerts_cyber`
- `alerts_login_risk`
- `alerts_tax_compliance`
- `alerts_relationship`

The generated `rule_code` values are controlled by config files and validated against `ref_rule_code_mapping.csv`.

## Project structure

```text
crr_data_generator_project/
├── createdata.py
├── config/
│   ├── alert_catalog.csv
│   └── ref_rule_code_mapping.csv
└── data/
    └── out/
```

## Run examples

Generate transaction alerts:

```bash
python createdata.py feed=alerts_transaction eod=15-05-2026:13:00:01 no_of_records=10000
```

Generate KYC alerts:

```bash
python createdata.py feed=alerts_kyc eod=15-05-2026:13:00:01 no_of_records=5000
```

Generate screening matches:

```bash
python createdata.py feed=screening_matches eod=15-05-2026:13:00:01 no_of_records=2000
```

With output directory:

```bash
python createdata.py feed=alerts_transaction eod=15-05-2026:13:00:01 no_of_records=10000 output_dir=data/out
```

With deterministic seed:

```bash
python createdata.py feed=alerts_transaction eod=15-05-2026:13:00:01 no_of_records=10000 seed=42
```

## Important design rule

Every generated `rule_code` must exist in `config/ref_rule_code_mapping.csv`.

The generator enforces this. If a rule exists in `alert_catalog.csv` but not in the mapping table, it fails immediately.

This mimics a real enterprise control:
unmapped rule codes should not silently flow into Silver scoring.
