import argparse
import csv
import json
import os
import random
from datetime import datetime, timedelta
from pathlib import Path

SUPPORTED_DATE_FORMATS = [
    "%d-%m-%Y:%H:%M:%S",
    "%d-%m-%Y %H:%M:%S",
    "%Y-%m-%d %H:%M:%S"
]

FEED_OUTPUT_NAMES = {
    "alerts_transaction": "bronze_alerts_transaction_raw",
    "alerts_kyc": "bronze_alerts_kyc_raw",
    "screening_matches": "bronze_screening_matches_raw",
    "alerts_fraud": "bronze_alerts_fraud_raw",
    "alerts_cyber": "bronze_alerts_cyber_raw",
    "alerts_login_risk": "bronze_alerts_login_risk_raw",
    "alerts_tax_compliance": "bronze_alerts_tax_compliance_raw",
    "alerts_relationship": "bronze_alerts_relationship_raw",
}

COUNTRIES = ["USA", "NLD", "PHL", "UAE", "TUR", "CYP", "IRN", "RUS", "CHE"]
SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
CHANNELS = ["WIRE", "ONLINE", "SWIFT", "MOBILE", "CARD"]
DOC_TYPES = ["PASSPORT", "ID_CARD", "PROOF_OF_ADDRESS", "BUSINESS_LICENSE"]
DEVICE_TYPES = ["MOBILE", "LAPTOP", "TABLET", "DESKTOP"]
MERCHANT_CATEGORIES = ["E_COMMERCE", "ATM", "POS", "TRAVEL", "GAMING"]


def parse_key_value_args(argv):
    parsed = {}
    for item in argv:
        if "=" not in item:
            raise ValueError(f"Invalid argument '{item}'. Use key=value format, e.g. eod=15-05-2026:13:00:01")
        key, value = item.split("=", 1)
        parsed[key.strip()] = value.strip()
    return parsed


def parse_datetime(value):
    for fmt in SUPPORTED_DATE_FORMATS:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            pass
    raise ValueError(
        f"Invalid eod format '{value}'. Use dd-mm-yyyy:HH:MM:SS, e.g. 15-05-2026:13:00:01"
    )


def load_config(config_file_path):
    """Load configuration from JSON file."""
    with open(config_file_path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_csv_as_dicts(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def load_catalog(feed_name, config_dir):
    catalog_path = Path(config_dir) / "alert_catalog.csv"
    mapping_path = Path(config_dir) / "ref_rule_code_mapping.csv"

    catalog = load_csv_as_dicts(catalog_path)
    mapping = load_csv_as_dicts(mapping_path)

    active_mapping_keys = {
        (row["source_system"], row["raw_rule_code"])
        for row in mapping
        if row["active_flag"].upper() == "TRUE"
    }

    feed_rules = [row for row in catalog if row["feed_name"] == feed_name]

    if not feed_rules:
        valid_feeds = sorted(set(row["feed_name"] for row in catalog))
        raise ValueError(f"Unknown feed_name '{feed_name}'. Valid values: {valid_feeds}")

    for row in feed_rules:
        key = (row["source_system"], row["rule_code"])
        if key not in active_mapping_keys:
            raise ValueError(
                f"Rule code {key} exists in alert_catalog.csv but not active in ref_rule_code_mapping.csv"
            )

    return feed_rules


def random_timestamp(eod):
    # Generate timestamp during the same EOD date, from midnight to the EOD time
    start_of_day = eod.replace(hour=0, minute=0, second=0, microsecond=0)
    max_seconds = int((eod - start_of_day).total_seconds())
    seconds_back = random.randint(0, max_seconds)
    return eod - timedelta(seconds=seconds_back)


def customer_id():
    return f"CUST{random.randint(100000, 999999)}"


def alert_id(feed_name):
    prefix_map = {
        "alerts_transaction": "Aml_AT",
        "alerts_kyc": "kyc_ak",
        "screening_matches": "scr_sm",
        "alerts_fraud": "frd_af",
        "alerts_cyber": "cyb_ac",
        "alerts_login_risk": "login_lr",
        "alerts_tax_compliance": "tax_tc",
        "alerts_relationship": "rel_ar",
    }
    prefix = prefix_map.get(feed_name)
    if prefix is None:
        prefix = "".join([part[0] for part in feed_name.split("_")]).lower()
    return f"{prefix}_{random.randint(100000000, 99999999999)}"


def base_row(rule, feed_name, eod):
    return {
        "alert_id": alert_id(feed_name),
        "customer_id": customer_id(),
        "alert_timestamp": random_timestamp(eod).strftime("%Y-%m-%d %H:%M:%S"),
        "rule_code": rule["rule_code"],
        "alert_subtype": rule["alert_subtype"],
        "severity": random.choices(SEVERITIES, weights=[10, 35, 40, 15])[0],
        "source_system": rule["source_system"],
    }


def enrich_row(feed_name, row):
    if feed_name == "alerts_transaction":
        print("Transaction feed enrichment is currently disabled for testing purposes.")

    elif feed_name == "alerts_kyc":
        row.update({
            "document_type": random.choice(DOC_TYPES),
            "days_overdue": random.randint(1, 365),
            "kyc_issue_type": random.choice(["DOCUMENT_EXPIRED", "PERIODIC_REVIEW", "DOCUMENT_MISSING"]),
        })

    elif feed_name == "screening_matches":
        row.update({
            "screening_type": random.choice(["SANCTIONS", "PEP", "ADVERSE_MEDIA"]),
            "match_score": round(random.uniform(70, 99.9), 2),
            "review_status": random.choice(["UNDER_REVIEW", "CONFIRMED", "CLEAN"]),
        })

    elif feed_name == "alerts_fraud":
        row.update({
            "fraud_amount": round(random.uniform(100, 50000), 2),
            "fraud_channel": random.choice(["ONLINE", "MOBILE", "WIRE", "CARD"]),
            "beneficiary_name": random.choice(["John Doe", "Global Trade LLC", "Maria Lee", "Unknown Beneficiary"]),
        })

    elif feed_name == "alerts_cyber":
        row.update({
            "source_ip": f"10.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}",
            "device_id": f"DEV{random.randint(10000,99999)}",
            "login_country": random.choice(COUNTRIES),
        })

    elif feed_name == "alerts_login_risk":
        row.update({
            "login_country": random.choice(COUNTRIES),
            "ip_address": f"192.168.{random.randint(1,255)}.{random.randint(1,255)}",
            "device_type": random.choice(DEVICE_TYPES),
        })

    elif feed_name == "alerts_tax_compliance":
        row.update({
            "tax_country": random.choice(["USA", "NLD", "CHE", "UAE", "GBR"]),
            "tax_form_type": random.choice(["W9", "W8BEN", "CRS_FORM", "TIN_FORM"]),
            "tax_residency_status": random.choice(["DECLARED", "UNDECLARED", "MISMATCH", "MISSING"]),
        })

    elif feed_name == "alerts_relationship":
        row.update({
            "linked_customer_id": customer_id(),
            "relationship_type": random.choice(["ADDRESS_LINK", "ENTITY_LINK", "PEP_LINK"]),
            "network_risk_score": random.randint(10, 100),
        })

    return row


def generate(feed_name, eod, no_of_records, output_dir, config_dir, alert_type_distribution=None, seed=None):
    if seed is not None:
        random.seed(seed)

    feed_rules = load_catalog(feed_name, config_dir)
    output_name = FEED_OUTPUT_NAMES[feed_name]
    prefix = "".join([part[0] for part in feed_name.split("_")]).upper()

    rows = []
    
    # If alert_type_distribution is provided, use it; otherwise generate random records
    if alert_type_distribution:
        for alert_type, count in alert_type_distribution.items():
            # Find rules matching the alert type
            matching_rules = [r for r in feed_rules if r["rule_code"] == alert_type]
            if matching_rules:
                rule = matching_rules[0]
                for _ in range(count):
                    row = base_row(rule, feed_name, eod)
                    rows.append(enrich_row(feed_name, row))
    else:
        for _ in range(no_of_records):
            rule = random.choice(feed_rules)
            row = base_row(rule, feed_name, eod)
            rows.append(enrich_row(feed_name, row))

    output_path = Path(output_dir)
    feed_subdir = output_path.name if output_path.name != "out" else (
        feed_name.split("_", 1)[1] if feed_name.startswith("alerts_") else feed_name
    )

    if "out" in output_path.parts:
        out_index = len(output_path.parts) - 1 - list(reversed(output_path.parts)).index("out")
        base_output_dir = Path(*output_path.parts[: out_index + 1])
    else:
        base_output_dir = Path("data/out")

    date_dir = base_output_dir / str(eod.year) / f"{eod.month:02d}" / f"{eod.day:02d}" / feed_subdir
    date_dir.mkdir(parents=True, exist_ok=True)

    # Remove existing generated files for this feed/date before regenerating
    for existing_file in date_dir.glob("*"):
        if existing_file.is_file():
            try:
                existing_file.unlink()
            except PermissionError:
                print(f"Warning: could not delete locked file {existing_file}. Skipping it.")

    output_file = date_dir / f"{output_name}_{eod.strftime('%Y%m%d_%H%M%S')}.csv"

    if rows:
        headers = list(rows[0].keys())
        try:
            with open(output_file, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=headers)
                writer.writeheader()
                writer.writerows(rows)
        except PermissionError:
            alt_output_file = date_dir / f"{output_name}_{eod.strftime('%Y%m%d_%H%M%S')}_{random.randint(1000,9999)}.csv"
            print(f"Warning: could not write to {output_file}. Writing to alternate file {alt_output_file}.")
            with open(alt_output_file, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=headers)
                writer.writeheader()
                writer.writerows(rows)
            output_file = alt_output_file

        print(f"Generated {len(rows)} records")
        print(f"Feed: {feed_name}")
        print(f"Output: {output_file}")
    else:
        print(f"No records generated for feed: {feed_name}")


def main():
    parser = argparse.ArgumentParser(
        description="Generate CRR synthetic upstream alert feed CSV files.",
        epilog=(
            "Example: python createdata.py config=config/config.json\n"
            "Or: python createdata.py feed=alerts_transaction "
            "eod=15-05-2026:13:00:01 no_of_records=10000"
        )
    )
    parser.add_argument("kv", nargs="*", help="Arguments in key=value format")
    args = parser.parse_args()
    
    kv = parse_key_value_args(args.kv)

    # Determine configuration source
    default_config_path = Path("config") / "config.json"
    config_file = kv.get("config") or (str(default_config_path) if default_config_path.exists() else None)
    
    if config_file:
        # Load from config file
        config = load_config(config_file)
        eod = parse_datetime(config.get("eod", "15-05-2026:13:00:01"))
        config_dir = config.get("config_dir", "config")
        seed = config.get("seed")
        seed = int(seed) if seed is not None else None
        
        # Process all feeds from config
        print(f"Loading configuration from {config_file}")
        print(f"EOD: {eod}")
        print(f"Processing {len(config.get('feeds', []))} feeds...\n")
        
        for feed_config in config.get("feeds", []):
            feed_name = feed_config["name"]
            no_of_records = feed_config.get("no_of_records", 1000)
            output_folder = feed_config.get("output_folder", "data/out")
            alert_type_distribution = feed_config.get("alert_type_distribution")
            
            print(f"\n--- Generating data for {feed_name} ---")
            generate(
                feed_name,
                eod,
                no_of_records,
                output_folder,
                config_dir,
                alert_type_distribution=alert_type_distribution,
                seed=seed
            )
    else:
        # Original command-line argument mode
        feed = kv.get("feed", "alerts_transaction")
        eod = parse_datetime(kv.get("eod", "15-05-2026:13:00:01"))
        no_of_records = int(kv.get("no_of_records", "1000"))
        output_dir = kv.get("output_dir", "data/out")
        config_dir = kv.get("config_dir", "config")
        seed = kv.get("seed")
        seed = int(seed) if seed is not None else None

        generate(feed, eod, no_of_records, output_dir, config_dir, seed=seed)


if __name__ == "__main__":
    main()
