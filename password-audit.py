
import csv
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Password policy requirements
MIN_LENGTH = 16
MAX_PASSWORD_AGE_DAYS = 60

# Input and output files
INPUT_FILE = "password_metadata.csv"
OUTPUT_FILE = "password_audit_report.csv"


def audit_password_metadata(row):
    """
    Audits password compliance using metadata.

    Required CSV fields:
        username
        password_last_changed
        length_ok
        uppercase_ok
        number_ok
        special_ok

    No plaintext passwords are collected or stored.
    """

    errors = []

    username = row.get("username", "").strip()

    if not username:
        errors.append("Missing username")

    # Validate password change date
    try:
        last_changed = datetime.strptime(
            row["password_last_changed"],
            "%Y-%m-%d"
        ).replace(tzinfo=timezone.utc)

    except (ValueError, KeyError, TypeError):
        last_changed = None
        errors.append("Invalid or missing password change date")

    # Check password compliance requirements
    requirements = {
        "length_ok": "Password must be at least 16 characters",
        "uppercase_ok": "Password must contain an uppercase letter",
        "number_ok": "Password must contain a number",
        "special_ok": "Password must contain a special character"
    }

    for field, message in requirements.items():

        value = row.get(field, "").strip().lower()

        if value not in ("true", "false"):
            errors.append(f"Invalid or missing {field} metadata")

        elif value == "false":
            errors.append(message)

    # Check password age
    if last_changed is not None:

        current_time = datetime.now(timezone.utc)

        if last_changed > current_time:
            errors.append("Password change date is in the future")

        elif current_time - last_changed > timedelta(
            days=MAX_PASSWORD_AGE_DAYS
        ):
            errors.append(
                f"Password is older than {MAX_PASSWORD_AGE_DAYS} days"
            )

    return {
        "username": username,
        "status": "PASS" if not errors else "FAIL",
        "failed_requirements": "; ".join(errors)
    }


def audit_passwords():
    """Read password metadata and generate an audit report."""

    input_path = Path(INPUT_FILE)
    output_path = Path(OUTPUT_FILE)

    # Confirm the input file exists
    if not input_path.is_file():
        print(f"Error: {INPUT_FILE} was not found.")
        return

    results = []

    try:
        with input_path.open(
            "r",
            newline="",
            encoding="utf-8"
        ) as csvfile:

            reader = csv.DictReader(csvfile)

            required_columns = {
                "username",
                "password_last_changed",
                "length_ok",
                "uppercase_ok",
                "number_ok",
                "special_ok"
            }

            if not required_columns.issubset(
                set(reader.fieldnames or [])
            ):
                print("Error: Missing required CSV columns.")
                return

            for row in reader:
                results.append(
                    audit_password_metadata(row)
                )

    except (OSError, csv.Error) as error:
        print(f"Error reading input file: {error}")
        return

    # Export audit results without passwords
    try:
        with output_path.open(
            "w",
            newline="",
            encoding="utf-8"
        ) as csvfile:

            fieldnames = [
                "username",
                "status",
                "failed_requirements"
            ]

            writer = csv.DictWriter(
                csvfile,
                fieldnames=fieldnames
            )

            writer.writeheader()
            writer.writerows(results)

    except OSError as error:
        print(f"Error writing report: {error}")
        return

    # Display audit summary
    passed = sum(
        result["status"] == "PASS"
        for result in results
    )

    failed = sum(
        result["status"] == "FAIL"
        for result in results
    )

    print("=" * 50)
    print("USER PASSWORD SECURITY AUDIT")
    print("=" * 50)

    print(f"Accounts audited: {len(results)}")
    print(f"Accounts passing: {passed}")
    print(f"Accounts failing: {failed}")

    print(f"\nAudit report saved to: {output_path}")


if __name__ == "__main__":
    audit_passwords()
