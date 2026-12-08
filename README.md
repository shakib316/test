
import os
import sys
import json
from datetime import datetime, timezone

import google.auth
from google.auth.transport.requests import AuthorizedSession


# =====================================================
# CONFIGURATION
# =====================================================

PROJECT_ID = os.environ.get("GCP_PROJECT_ID", "YOUR_PROJECT_ID")
LOCATION = os.environ.get("CHRONICLE_LOCATION", "YOUR_REGION")
INSTANCE_ID = os.environ.get("CHRONICLE_INSTANCE_ID", "YOUR_INSTANCE_ID")

REGION_ENDPOINT = (
    f"https://{LOCATION}-chronicle.googleapis.com"
)

# Required: configure GOOGLE_APPLICATION_CREDENTIALS
# to point to your service account JSON file.

# =====================================================
# CREATE MANUAL CASE
# =====================================================

def create_manual_case(
    title,
    reason,
    assigned_user,
    tags=None,
    severity="MEDIUM",
    environment="Default Environment",
    description=None,
    automatic_playbook_attachment=True,
    playbooks=None
):

    try:
        # Authenticate using Google Cloud credentials
        credentials, _ = google.auth.default(
            scopes=[
                "https://www.googleapis.com/auth/cloud-platform"
            ]
        )

        session = AuthorizedSession(credentials)

        # Chronicle resource name
        resource_name = (
            f"projects/{PROJECT_ID}/"
            f"locations/{LOCATION}/"
            f"instances/{INSTANCE_ID}/LegacyCases"
        )

        # New manual case endpoint
        url = (
            f"{REGION_ENDPOINT}/v1alpha/"
            f"{resource_name}/legacyCases:createManualCase"
        )

        # Current UTC timestamp
        occurrence_time = (
            datetime.now(timezone.utc)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z")
        )

        # The documented request schema has no separate
        # description field. Preserve it in the reason.
        if description:
            reason = (
                f"{reason}\n\nDescription: {description}"
            )

        # Request payload
        payload = {
            "title": title,
            "reason": reason,
            "environment": environment,
            "assignedUser": assigned_user,
            "tags": tags or [],
            "playbooks": playbooks or [],
            "entities": [],
            "alertName": title,
            "occurenceTime": occurrence_time,
            "priority": severity.upper(),
            "automaticPlaybookAttachment":
                automatic_playbook_attachment
        }

        # Submit request
        response = session.post(
            url,
            json=payload,
            timeout=60
        )

        # Handle response
        if response.status_code in (200, 201):

            result = response.json()

            case_id = result.get("payload")

            print("Manual case created successfully")
            print("Case ID:", case_id)

            return {
                "success": True,
                "case_id": case_id,
                "response": result
            }

        else:

            print("Case creation failed")
            print("HTTP Status:", response.status_code)
            print("Response:", response.text)

            return {
                "success": False,
                "status_code": response.status_code,
                "error": response.text
            }

    except Exception as error:

        print("Execution error:", str(error))

        return {
            "success": False,
            "error": str(error)
        }


# =====================================================
# MAIN
# =====================================================

if __name__ == "__main__":

    result = create_manual_case(

        title="Test Manual Case",

        reason="Manual case created through Chronicle API",

        description="Test case description",

        assigned_user="YOUR_ASSIGNED_USER",

        tags=["Manual", "API"],

        severity="MEDIUM",

        environment="Default Environment",

        automatic_playbook_attachment=True,

        playbooks=[]
    )

    print(json.dumps(result, indent=4))
