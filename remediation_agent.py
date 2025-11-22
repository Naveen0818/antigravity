import argparse
import logging
import os
import sys
import shutil
import tempfile
from typing import Optional, List, Dict, Any

# Third-party imports
try:
    import nvdlib
    import libcst as cst
    from libcst import matchers as m
    from git import Repo, GitCommandError
    import google.generativeai as genai
    from huggingface_hub import InferenceClient
except ImportError as e:
    print(f"Missing dependency: {e}")
    print("Please install required packages: pip install nvdlib libcst gitpython google-generativeai huggingface_hub")
    sys.exit(1)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger("RemediationAgent")

class VulnerableCallTransformer(cst.CSTTransformer):
    """
    A LibCST Transformer to safely modify Python code.
    Used as a fallback or for specific deterministic fixes.
    """
    def leave_Call(self, original_node: cst.Call, updated_node: cst.Call) -> cst.Call:
        if m.matches(updated_node, m.Call(func=m.Attribute(value=m.Name("yaml"), attr=m.Name("load")))):
            logger.info("Detected unsafe 'yaml.load'. Replacing with 'yaml.safe_load'.")
            new_func = updated_node.func.with_changes(attr=cst.Name("safe_load"))
            return updated_node.with_changes(func=new_func)
        return updated_node

class VulnerabilityRemediator:
    """
    Cognitive Agent to remediate security vulnerabilities.
    Uses LLMs (Gemini or Hugging Face) to understand and fix code dynamically.
    Supports both local paths and remote git URLs.
    """

    def __init__(self, 
                 cve_id: str, 
                 repo_path: Optional[str] = None, 
                 repo_url: Optional[str] = None,
                 git_token: Optional[str] = None,
                 nvd_api_key: Optional[str] = None, 
                 llm_api_key: Optional[str] = None, 
                 llm_provider: str = "google"):
        
        self.cve_id = cve_id
        self.nvd_api_key = nvd_api_key
        self.llm_api_key = llm_api_key
        self.llm_provider = llm_provider.lower()
        self.repo_url = repo_url
        self.git_token = git_token
        self.is_remote = bool(repo_url)
        
        # Initialize Repo (Local or Remote)
        if self.is_remote:
            self.repo_path = self._clone_remote_repo()
        else:
            self.repo_path = os.path.abspath(repo_path) if repo_path else None
            
        if not self.repo_path:
            raise ValueError("Either repo_path or repo_url must be provided.")

        self.repo = self._init_repo()
        
        self.model = None
        if self.llm_api_key:
            if self.llm_provider == "google":
                logger.info("Initializing Google Gemini...")
                genai.configure(api_key=self.llm_api_key)
                self.model = genai.GenerativeModel('gemini-1.5-flash')
            elif self.llm_provider == "huggingface":
                logger.info("Initializing Hugging Face Inference API...")
                self.model = InferenceClient(model="google/gemma-2-9b-it", token=self.llm_api_key)
            else:
                logger.warning(f"Unknown provider '{self.llm_provider}'. Cognitive features disabled.")
        else:
            logger.warning("No LLM API Key provided. Running in deterministic mode only.")

    def _clone_remote_repo(self) -> str:
        """Clones a remote repository to a temporary directory."""
        if not self.git_token:
            raise ValueError("git_token is required for remote repository operations.")
        
        # Insert token into URL for auth: https://TOKEN@github.com/user/repo.git
        auth_url = self.repo_url.replace("https://", f"https://{self.git_token}@")
        
        temp_dir = tempfile.mkdtemp()
        logger.info(f"Cloning {self.repo_url} to temporary directory {temp_dir}...")
        try:
            Repo.clone_from(auth_url, temp_dir)
            return temp_dir
        except GitCommandError as e:
            logger.error(f"Failed to clone repository: {e}")
            shutil.rmtree(temp_dir)
            raise

    def _init_repo(self) -> Repo:
        if not os.path.exists(self.repo_path):
            raise FileNotFoundError(f"Repository path does not exist: {self.repo_path}")
        try:
            repo = Repo(self.repo_path)
            if repo.bare:
                raise ValueError(f"Repository at {self.repo_path} is bare.")
            
            # Configure user for commits if not set
            reader = repo.config_reader()
            if not reader.has_option("user", "email"):
                repo.config_writer().set_value("user", "name", "Remediation Agent").release()
                repo.config_writer().set_value("user", "email", "agent@antigravity.ai").release()
                
            return repo
        except GitCommandError as e:
            logger.error(f"Failed to initialize repository: {e}")
            raise

    def cleanup(self):
        """Cleans up temporary directories if remote repo was used."""
        if self.is_remote and os.path.exists(self.repo_path):
            logger.info(f"Cleaning up temporary directory {self.repo_path}...")
            shutil.rmtree(self.repo_path)

    def get_vulnerability_details(self) -> Dict[str, Any]:
        logger.info(f"Querying NVD for {self.cve_id}...")
        try:
            results = nvdlib.searchCVE(cveId=self.cve_id, key=self.nvd_api_key, limit=1)
            if not results:
                raise ValueError(f"CVE {self.cve_id} not found in NVD.")
            
            cve_item = results[0]
            description = "No description available."
            if hasattr(cve_item, 'descriptions') and cve_item.descriptions:
                description = cve_item.descriptions[0].value
            
            details = {
                "id": cve_item.id,
                "description": description,
            }
            logger.info(f"Retrieved details for {self.cve_id}")
            return details
        except Exception as e:
            logger.error(f"Error querying NVD: {e}")
            raise

    def create_fix_branch(self) -> str:
        branch_name = f"fix/{self.cve_id}"
        try:
            # Fetch latest to ensure we don't conflict
            if self.is_remote:
                self.repo.remotes.origin.fetch()

            if branch_name in self.repo.heads:
                new_branch = self.repo.heads[branch_name]
            else:
                new_branch = self.repo.create_head(branch_name)
            new_branch.checkout()
            return branch_name
        except GitCommandError as e:
            logger.error(f"Git error: {e}")
            raise

    def apply_dependency_fix(self, package_name: str, fixed_version: str) -> bool:
        req_path = os.path.join(self.repo_path, "requirements.txt")
        if not os.path.exists(req_path):
            return False

        logger.info(f"Scanning requirements.txt for '{package_name}'...")
        try:
            with open(req_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()

            modified = False
            new_lines = []
            
            for line in lines:
                stripped = line.strip()
                if stripped.lower().startswith(package_name.lower()):
                    logger.info(f"Updating dependency: {stripped} -> {package_name}=={fixed_version}")
                    new_lines.append(f"{package_name}=={fixed_version}\n")
                    modified = True
                else:
                    new_lines.append(line)

            if modified:
                with open(req_path, 'w', encoding='utf-8') as f:
                    f.writelines(new_lines)
                return True
            return False
        except IOError as e:
            logger.error(f"File error: {e}")
            raise

    def _generate_llm_fix(self, source_code: str, description: str) -> Optional[str]:
        if not self.model:
            return None

        prompt = f"""
You are a Senior DevSecOps Engineer. 
Fix the security vulnerability described below in the provided Python code.

Vulnerability Description:
{description}

Instructions:
1. Analyze the code for the described vulnerability.
2. Apply a secure fix.
3. Preserve existing comments and style as much as possible.
4. Return ONLY the full fixed Python code. Do not include markdown formatting (like ```python).

Vulnerable Code:
{source_code}
"""
        try:
            logger.info(f"Sending code to {self.llm_provider} for cognitive remediation...")
            
            fixed_code = ""
            if self.llm_provider == "google":
                response = self.model.generate_content(prompt)
                fixed_code = response.text.strip()
            elif self.llm_provider == "huggingface":
                messages = [{"role": "user", "content": prompt}]
                response = self.model.chat_completion(messages, max_tokens=2048)
                fixed_code = response.choices[0].message.content.strip()

            # Cleanup markdown if present
            if fixed_code.startswith("```python"):
                fixed_code = fixed_code[9:]
            if fixed_code.startswith("```"):
                fixed_code = fixed_code[3:]
            if fixed_code.endswith("```"):
                fixed_code = fixed_code[:-3]
                
            return fixed_code
        except Exception as e:
            logger.error(f"LLM Generation failed: {e}")
            return None

    def apply_code_fix(self, file_path: str, description: str) -> bool:
        full_path = os.path.join(self.repo_path, file_path)
        if not os.path.exists(full_path):
            logger.warning(f"File not found: {file_path}")
            return False

        with open(full_path, 'r', encoding='utf-8') as f:
            source_code = f.read()

        # Strategy 1: Cognitive Fix (LLM)
        if self.model:
            fixed_code = self._generate_llm_fix(source_code, description)
            if fixed_code and fixed_code != source_code:
                logger.info(f"Applying LLM-generated fix to {file_path}")
                with open(full_path, 'w', encoding='utf-8') as f:
                    f.write(fixed_code)
                return True

        # Strategy 2: Deterministic Fix (LibCST) - Fallback
        logger.info("Attempting deterministic fallback fix...")
        try:
            source_tree = cst.parse_module(source_code)
            transformer = VulnerableCallTransformer()
            modified_tree = source_tree.visit(transformer)

            if not modified_tree.deep_equals(source_tree):
                logger.info(f"Applying LibCST fix to {file_path}")
                with open(full_path, 'w', encoding='utf-8') as f:
                    f.write(modified_tree.code)
                return True
        except Exception as e:
            logger.error(f"LibCST error: {e}")

        return False

    def commit_and_push(self, message: str) -> bool:
        try:
            if self.repo.is_dirty(untracked_files=True):
                self.repo.git.add(A=True)
                self.repo.index.commit(message)
                logger.info(f"Committed changes: {message}")
                
                if self.is_remote:
                    logger.info("Pushing changes to remote...")
                    origin = self.repo.remote(name='origin')
                    origin.push(refspec=f'{self.repo.active_branch}:{self.repo.active_branch}')
                    logger.info("Push successful.")
                
                return True
            return False
        except GitCommandError as e:
            logger.error(f"Git commit/push failed: {e}")
            raise

def main():
    parser = argparse.ArgumentParser(description="Cognitive Vulnerability Remediation Agent")
    parser.add_argument("cve_id", help="The CVE ID to remediate")
    parser.add_argument("--repo-path", help="Path to local git repository")
    parser.add_argument("--repo-url", help="URL of remote git repository")
    parser.add_argument("--git-token", help="Git Access Token for remote operations")
    
    parser.add_argument("--nvd-key", help="NVD API Key", default=None)
    parser.add_argument("--llm-key", help="API Key for Cognitive Features", default=os.getenv("LLM_API_KEY"))
    parser.add_argument("--provider", help="LLM Provider (google or huggingface)", default="google")
    
    parser.add_argument("--package", help="Vulnerable package name", default=None)
    parser.add_argument("--fixed-version", help="Fixed version", default=None)
    parser.add_argument("--target-file", help="Specific file to scan", default=None)

    args = parser.parse_args()

    if not args.repo_path and not args.repo_url:
        print("Error: You must provide either --repo-path or --repo-url")
        sys.exit(1)

    agent = VulnerabilityRemediator(
        cve_id=args.cve_id,
        repo_path=args.repo_path,
        repo_url=args.repo_url,
        git_token=args.git_token,
        nvd_api_key=args.nvd_key,
        llm_api_key=args.llm_key,
        llm_provider=args.provider
    )

    try:
        details = agent.get_vulnerability_details()
        agent.create_fix_branch()

        changes_made = False

        if args.package and args.fixed_version:
            if agent.apply_dependency_fix(args.package, args.fixed_version):
                changes_made = True

        target_files = [args.target_file] if args.target_file else []
        for file_path in target_files:
            if agent.apply_code_fix(file_path, details['description']):
                changes_made = True

        if changes_made:
            agent.commit_and_push(f"Security: Remediate {args.cve_id}")
        else:
            logger.info("No changes applied.")
            
    except Exception as e:
        logger.critical(f"Critical error: {e}")
        sys.exit(1)
    finally:
        agent.cleanup()

if __name__ == "__main__":
    main()
