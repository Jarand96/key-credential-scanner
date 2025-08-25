import re
import json
import os
from datetime import datetime, timezone

from azure.identity import DefaultAzureCredential
from azure.mgmt.resource import ResourceManagementClient
from azure.mgmt.logic import LogicManagementClient
from azure.mgmt.automation import AutomationClient
from msgraph import GraphServiceClient
from msgraph.generated.applications.applications_request_builder import ApplicationsRequestBuilder
from kiota_abstractions.api_error import APIError

def find_hardcoded_secrets(text_content: str):
    """
    Searches for a wide range of hardcoded secrets in a given string.

    Args:
        text_content (str): The text content to scan (e.g., script content, JSON definition).

    Returns:
        list: A list of tuples, where each tuple contains the found key and its raw value.
    """
    if not text_content:
        return []

    found_secrets = []
    
    # Regex for identifying secrets, case-insensitive.
    # This looks for key-value pairs in JSON, YAML, or variable assignments.
    pattern = re.compile(
        r'["\']?('
        # OAuth / Generic Tokens
        r'client_id|clientId|client_secret|api_key|secret_key|access_key|'
        r'token|auth_token|access_token|bearer_token|refresh_token|'
        # Passwords
        r'password|pwd|pass|secret|credential|passphrase|'
        # Azure Specific
        r'subscription_key|storage_key|account_key|sas_token|connection_string'
        r')["\']?\s*[:=]\s*["\']([^"\']+)["\']',
        re.IGNORECASE
    )

    matches = pattern.finditer(text_content)
    for match in matches:
        key = match.group(1)
        value = match.group(2)
        found_secrets.append((key, value))

    return found_secrets

async def check_entra_id_for_active_secrets(graph_client: GraphServiceClient, client_id: str):
    """
    Checks Microsoft Entra ID to see if an application has active secrets using a filter query.

    Args:
        graph_client (GraphServiceClient): The Microsoft Graph service client.
        client_id (str): The client ID (application ID) to check.

    Returns:
        bool: True if an active secret is found, False otherwise. None if app not found or on error.
    """
    try:
        # Use a filter query for robustness.
        query_params = ApplicationsRequestBuilder.ApplicationsRequestBuilderGetQueryParameters(
            filter=f"appId eq '{client_id}'",
            select=["id", "appId", "passwordCredentials"]
        )
        request_configuration = ApplicationsRequestBuilder.ApplicationsRequestBuilderGetRequestConfiguration(
            query_parameters=query_params,
        )
        response = await graph_client.applications.get(request_configuration=request_configuration)

        if not response or not response.value:
            print(f"          [INFO] Client ID {client_id} was not found via filter search in this Entra ID tenant.")
            return None
        
        app = response.value[0]
        if not app.password_credentials:
            return False

        now = datetime.now(timezone.utc)
        for secret in app.password_credentials:
            if secret.end_date_time and secret.end_date_time > now:
                return True
        return False

    except APIError as e:
        print(f"          [?] An API error occurred while checking client_id {client_id}. Status: {e.response_status_code}.")
        print(f"              Ensure the identity has 'Application.Read.All' permissions.")
        return None
    except Exception as e:
        print(f"          [?] An unexpected error occurred while checking client_id {client_id}: {e}")
        return None

async def scan_logic_apps(logic_client: LogicManagementClient, graph_client: GraphServiceClient, rg_name: str):
    """Scans all Logic Apps in a resource group for secrets."""
    print(f"\n  -- Scanning Logic Apps in {rg_name} --")
    try:
        workflows = logic_client.workflows.list_by_resource_group(rg_name)
        logic_app_found = False
        for workflow in workflows:
            logic_app_found = True
            print(f"    - Analyzing Logic App: {workflow.name}")
            try:
                workflow_details = logic_client.workflows.get(rg_name, workflow.name)
                if workflow_details.definition:
                    credentials = find_hardcoded_secrets(json.dumps(workflow_details.definition))
                    if credentials:
                        print(f"      [!] Potential credentials found in {workflow.name}:")
                        client_ids_found = []
                        for key, value in credentials:
                            if "secret" in key.lower() or "key" in key.lower() or "password" in key.lower():
                                value_display = f"{value[:4]}...{value[-4:]}"
                            else:
                                value_display = value
                                if "id" in key.lower():
                                    client_ids_found.append(value)
                            print(f"          - {key}: {value_display}")
                        
                        for cid in set(client_ids_found):
                            has_active_secret = await check_entra_id_for_active_secrets(graph_client, cid)
                            if has_active_secret:
                                print(f"          [!!!] Client ID {cid} has an ACTIVE secret in Entra ID. Consider replacing with user assigned managed identities.")
            except Exception as e:
                print(f"    [!] Error processing Logic App {workflow.name}: {e}")
        if not logic_app_found:
            print("      No Logic Apps found.")
    except Exception as e:
        print(f"    [!] Error scanning Logic Apps in {rg_name}: {e}")

async def scan_automation_accounts(automation_client: AutomationClient, graph_client: GraphServiceClient, rg_name: str):
    """Scans all automation accounts in a resource group for secrets."""
    print(f"\n  -- Scanning Automation Accounts in {rg_name} --")
    try:
        accounts = automation_client.automation_account.list_by_resource_group(rg_name)
        account_found = False
        for account in accounts:
            account_found = True
            print(f"\n    - Analyzing Automation Account: {account.name}")

            # Scan Runbooks for hardcoded secrets
            runbooks = automation_client.runbook.list_by_automation_account(rg_name, account.name)
            for runbook in runbooks:
                runbook_type_lower = runbook.runbook_type.lower()
                # Use a more flexible check for scannable types.
                if 'powershell' in runbook_type_lower or 'python' in runbook_type_lower:
                    runbook_content = None
                    source = None

                    # Try to get draft content first.
                    try:
                        runbook_stream = automation_client.runbook_draft.get_content(rg_name, account.name, runbook.name)
                        runbook_bytes = runbook_stream.read()
                        #runbook_content_bytes = b"".join(list(stream))
                        runbook_content = runbook_bytes.decode('utf-8', errors='ignore')
                        print(runbook_content)
                        source = "DRAFT"
                    except Exception:
                        # If getting draft fails fall back to published.
                        try:
                            runbook_stream = automation_client.runbook.get_content(rg_name, account.name, runbook.name)
                            runbook_bytes = runbook_stream.read()
                            #runbook_content_bytes = b"".join(list(stream))
                            runbook_content = runbook_bytes.decode('utf-8', errors='ignore')
                            print(runbook_content)
                            source = "PUBLISHED"
                        except Exception as pub_e:
                            # If both fail
                            print(f"      [INFO] Could not retrieve content (draft or published) for runbook '{runbook.name}'. Error: {pub_e}")
                    
                    # Scan the content if we successfully retrieved it
                    if runbook_content:
                        secrets_in_runbook = find_hardcoded_secrets(runbook_content)
                        if secrets_in_runbook:
                            print(f"      [!] Potential credentials found in {source} content of Runbook '{runbook.name}':")
                            client_ids_found = []
                            for key, value in secrets_in_runbook:
                                if "secret" in key.lower() or "key" in key.lower() or "password" in key.lower():
                                    value_display = f"{value[:4]}...{value[-4:]}" if len(value) > 8 else value
                                else:
                                    value_display = value
                                    if "id" in key.lower():
                                        client_ids_found.append(value)
                                print(f"          - {key}: {value_display}")
                            
                            for cid in set(client_ids_found):
                                has_active_secret = await check_entra_id_for_active_secrets(graph_client, cid)
                                if has_active_secret:
                                    print(f"          [!!!] HIGH RISK: Client ID {cid} has an ACTIVE secret in Entra ID.")
                else:
                    print(f"      [INFO] Skipping non-text runbook '{runbook.name}' (Type: {runbook.runbook_type}).")

            # Scan for unencrypted variables
            variables = automation_client.variable.list_by_automation_account(rg_name, account.name)
            for var in variables:
                if not var.is_encrypted:
                    print(f"      [!!!] HIGH RISK: Found unencrypted Automation Variable: '{var.name}'")

        if not account_found:
            print("      No Automation Accounts found.")
    except Exception as e:
        print(f"    [!] Error scanning automation accounts in {rg_name}: {e}")


async def main():
    """
    Main function to orchestrate the scanning of Azure resources for credentials.
    """
    print("Starting Azure credential scan...")

    try:
        credential = DefaultAzureCredential()
        subscription_id = os.environ.get("AZURE_SUBSCRIPTION_ID")
        if not subscription_id:
            print("Error: AZURE_SUBSCRIPTION_ID environment variable not set.")
            return
    except Exception as e:
        print(f"Authentication failed: {e}")
        return

    # Initialize all necessary clients
    resource_client = ResourceManagementClient(credential, subscription_id)
    logic_client = LogicManagementClient(credential, subscription_id)
    automation_client = AutomationClient(credential, subscription_id)
    graph_client = GraphServiceClient(credentials=credential, scopes=['https://graph.microsoft.com/.default'])

    print(f"Successfully authenticated. Scanning subscription: {subscription_id}")

    try:
        resource_groups = resource_client.resource_groups.list()
        for rg in resource_groups:
            print(f"\n--- Scanning Resource Group: {rg.name} ---")

            # --- Scan Logic Apps ---
            await scan_logic_apps(logic_client, graph_client, rg.name)

            # --- Scan Automation Accounts ---
            await scan_automation_accounts(automation_client, graph_client, rg.name)

    except Exception as e:
        print(f"\nAn error occurred during the scan: {e}")

    print("\nScan complete.")

if __name__ == "__main__":
    import asyncio
    asyncio.run(main())
