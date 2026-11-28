"""DevSecOps security validation toolkit for Terraform on AWS.

Runs Terraform, Checkov and OPA/Conftest, normalises their output into one
report format, applies the deployment security gate, detects infrastructure
drift and records deployments. The Streamlit dashboard reads the reports this
package writes.
"""

__version__ = "1.0.0"
