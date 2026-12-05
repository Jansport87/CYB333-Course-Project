
import csv
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Password policy requirements
MIN_LENGTH = 16
MAX_PASSWORD_AGE_DAYS = 60

# Input and output files
INPUT_FILE = "password_metadata.csv"
OUTPUT_FILE = "password_audit_report.csv"

# Audit plaintext passwords
def audit_password_metadata(row):
    """Audit plaintext passwords without displaying or saving them."""

    errors = []

    username = row.get("username", "").strip()
    password = row.get("password", "")

    if not username:
        errors.append("Missing username")

    if not password:
        errors.append("Missing password")

    # Check password length
    if password and len(password) < MIN_LENGTH:
        errors.append("Password must be at least 16 characters")

    # Check uppercase letters
    if password and not re.search(r"[A-Z]", password):
        errors.append("Password must contain an uppercase letter")

    # Check numbers
    if password and not re.search(r"[0-9]", password):
        errors.append("Password must contain a number")

    # Check special characters
    if password and not re.search(r"[^A-Za-z0-9]", password):
        errors.append("Password must contain a special character")

    # Check password age
    try:
        last_changed = datetime.strptime(
            row["last_changed"],
            "%Y-%m-%d"
        ).replace(tzinfo=timezone.utc)

        current_time = datetime.now(timezone.utc)

        if last_changed > current_time:
            errors.append("Password change date is in the future")

        elif current_time - last_changed > timedelta(
            days=MAX_PASSWORD_AGE_DAYS
        ):
            errors.append("Password is older than 60 days")

    except (ValueError, KeyError, TypeError):
        errors.append("Invalid or missing password change date")

    return {
        "username": username,
        "status": "PASS" if not errors else "FAIL",
        "failed_requirements": "; ".join(errors)
    }

# Main function to audit passwords
def audit_passwords():

    input_path = Path(INPUT_FILE)
    output_path = Path(OUTPUT_FILE)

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
                "password",
                "last_changed"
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

    # Export report without plaintext passwords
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
