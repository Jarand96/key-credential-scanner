# Azure Credential Scanner

## Overview

This is a script to help you identify hard-coded secrets in your Azure environment.

The script cross-references discovered Client IDs with Microsoft Entra ID to verify if they are associated with an application that has an active, valid secret. This can be used to identify where you are using client secrets that can be replaced with user-assigned managed identities.

## How to Run

1. Duplicate this repository
2. Run `pip install -r requirements.txt` (or install the packages individually).
3. Install Az Cli and Run `az login` in your terminal.
4. Set the `AZURE_SUBSCRIPTION_ID` environment variable.
5. Run the script `python helper.py`