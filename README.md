Project Objective and Features

The primary objective of this project is to develop a functional Python script capable of auditing passwords against predefined security standards. To achieve this, the password auditing script includes the following features:

Password Length Verification: Checks if passwords meet the minimum length requirement of 16 characters.
Uppercase Character Verification: Ensures each password contains at least one uppercase letter.
Number Verification: Ensures each password contains at least one numerical digit.
Special Character Verification: Ensures each password contains at least one special character.
Password Age Verification: Checks if passwords are older than 60 days.
CSV Import: Reads associated metadata from an input CSV file.
Audit Results: Displays a concise summary of the audit results in the command terminal.
CSV Report Generation: Creates a separate CSV file documenting the audit results and identifying specific reasons for failed audits.
Error Handling: Uses Python exception handling to account for potential problems when reading input files, processing records, and generating output reports.

Prerequisites and Dependencies

The following software and resources are required to run the project:

Python 3: Required to execute the script.
CSV Input File: A properly formatted CSV file containing password information and password dates.
Text Editor or IDE (Optional): Any Python-compatible editor that can be used to review or modify the script.
Command Prompt or Terminal: Used to execute the Python script and display the audit results.

Installation and Setup

1. Download or Clone the Repository: Clone the repository using Git or download the repository as a ZIP file and extract its contents to a folder on your computer.
2. Verify Python Installation: Open Command Prompt or a terminal and verify that Python is installed.
3. Prepare the Input CSV File: Place the input CSV file in the same directory as the Python script. The script expects the input file to be named: password_metadata.csv. The CSV file must contain the appropriate column headers and information expected by the script, which should correspond to the fields used in the script's CSV-reading functionality. Incorrect formatting or missing information may prevent the audit from executing successfully.
4. Running the Script: Once the repository and input CSV file are prepared, open Command Prompt or a terminal and navigate to the project directory. Execute the script using: python password_audit.py. Replace password_audit.py with the actual filename if it differs.

Error Handling and Troubleshooting

Basic error handling has been incorporated to improve the reliability of the script. Some potential issues may include:

Input File Not Found: Verify that password_metadata.csv exists in the project directory and that its filename matches the expected name.
Incorrect CSV Formatting: Confirm that the CSV file contains the required column headers and properly formatted information.
Invalid Date Values: Verify that password update dates follow the date format expected by the script.
File Access Issues: Ensure that the script has permission to read the input file and write the output report.
Missing or Incomplete Information: Check that all required CSV fields contain valid information.
