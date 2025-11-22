from fastapi import FastAPI, HTTPException, BackgroundTasks
from pydantic import BaseModel, Field
from typing import Optional, List
import logging
import os
from remediation_agent import VulnerabilityRemediator

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("API")

app = FastAPI(
    title="Auto-Remediation Agent API",
    description="API for automated vulnerability remediation using NVD, LibCST, and Git.",
    version="1.0.0"
)

class RemediationRequest(BaseModel):
    cve_id: str = Field(..., description="The CVE ID to remediate (e.g., CVE-2024-1234)")
    repo_path: Optional[str] = Field(None, description="Absolute path to the target git repository (Local)")
    repo_url: Optional[str] = Field(None, description="URL of the remote git repository (Cloud)")
    git_token: Optional[str] = Field(None, description="Git Access Token for remote operations")
    nvd_api_key: Optional[str] = Field(None, description="NVD API Key for higher rate limits")
    llm_api_key: Optional[str] = Field(None, description="API Key for cognitive remediation")
    llm_provider: Optional[str] = Field("google", description="LLM Provider: 'google' or 'huggingface'")
    package: Optional[str] = Field(None, description="Name of the vulnerable package to upgrade")
    fixed_version: Optional[str] = Field(None, description="The version to upgrade to")
    target_files: Optional[List[str]] = Field(None, description="List of specific python files to scan for code fixes")

class RemediationResponse(BaseModel):
    status: str
    message: str
    branch_name: Optional[str] = None
    changes_applied: bool
    details: dict

@app.get("/")
def health_check():
    return {"status": "healthy", "service": "Remediation Agent"}

@app.post("/remediate", response_model=RemediationResponse)
def trigger_remediation(request: RemediationRequest):
    """
    Trigger the remediation process for a given CVE and Repository.
    """
    if not request.repo_path and not request.repo_url:
        raise HTTPException(status_code=400, detail="Either repo_path or repo_url must be provided.")

    try:
        # Initialize the agent
        agent = VulnerabilityRemediator(
            cve_id=request.cve_id,
            repo_path=request.repo_path,
            repo_url=request.repo_url,
            git_token=request.git_token,
            nvd_api_key=request.nvd_api_key,
            llm_api_key=request.llm_api_key,
            llm_provider=request.llm_provider
        )

        # Step 1: Get Details
        cve_details = agent.get_vulnerability_details()
        
        # Step 2: Create Branch
        branch_name = agent.create_fix_branch()
        
        changes_made = False
        logs = []

        # Step 3: Apply Dependency Fix
        if request.package and request.fixed_version:
            if agent.apply_dependency_fix(request.package, request.fixed_version):
                changes_made = True
                logs.append(f"Updated {request.package} to {request.fixed_version}")
        
        # Step 4: Apply Code Fix
        if request.target_files:
            for file_path in request.target_files:
                if agent.apply_code_fix(file_path, cve_details.get("description", "")):
                    changes_made = True
                    logs.append(f"Applied fix to {file_path}")

        # Step 5: Commit and Push
        if changes_made:
            commit_msg = f"Security: Remediate {request.cve_id}"
            if request.package:
                commit_msg += f" (Upgrade {request.package} to {request.fixed_version})"
            agent.commit_and_push(commit_msg)
            
            agent.cleanup() # Clean up temp dirs if remote
            
            return RemediationResponse(
                status="success",
                message="Remediation applied, committed, and pushed successfully.",
                branch_name=branch_name,
                changes_applied=True,
                details={
                    "cve_description": cve_details.get("description", "")[:200] + "...",
                    "actions": logs
                }
            )
        else:
            agent.cleanup()
            return RemediationResponse(
                status="success",
                message="No changes were required or applied.",
                branch_name=branch_name,
                changes_applied=False,
                details={
                    "cve_description": cve_details.get("description", "")[:200] + "...",
                    "info": "Checked dependencies and code, but no modifications were triggered."
                }
            )

    except Exception as e:
        logger.error(f"Remediation failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
