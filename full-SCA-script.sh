#!/usr/bin/env bash

# This script runs various Software Composition Analysis (SCA) tools
# (Snyk, Trivy, Syft, Grype) against the project, processes their
# output, and saves the results. It is intended to be run from the project root.

# Exit immediately if a command exits with a non-zero status.
set -e
# Exit with non-zero status if any command in a pipeline fails.
set -o pipefail

# --- Functions ---

# Function to check for required command-line tools
check_tools() {
    echo "Checking for required tools..."
    for tool in snyk trivy syft grype jq; do
        if ! command -v "$tool" &> /dev/null; then
            echo "Error: Required tool '$tool' is not installed or not in PATH."
            exit 1
        fi
    done
    echo "All required tools are installed."
}

# Function to set up output directories
setup_directories() {
    echo "Setting up output directories..."
    # Define output directories based on the existing project structure
    SNYK_DIR="results-repo-scanning/snyk"
    TRIVY_DIR="results-repo-scanning/trivy"
    SYFT_GRYPE_DIR="results-repo-scanning/syft+grype"

    mkdir -p "${SNYK_DIR}"
    mkdir -p "${TRIVY_DIR}"
    mkdir -p "${SYFT_GRYPE_DIR}"
    echo "Output directories are ready."
}

# --- Main Script ---

# Run pre-flight and setup
check_tools
setup_directories

echo "SCA analysis started. Results will be saved in 'results-repo-scanning/'."

#############
# Snyk
#############
echo "Running Snyk..."
# Correcting output location to be consistent with other tools
SNYK_JSON_OUT="${SNYK_DIR}/snyk-repo-results.json"
snyk test --json > "${SNYK_JSON_OUT}"

jq -r '.vulnerabilities[] | [.identifiers.CVE[0], .severity, .packageName, .version, .title] | @csv' "${SNYK_JSON_OUT}" > "${SNYK_DIR}/snyk_results.csv"

#############
# Trivy
#############
echo "Running Trivy..."
# Correcting output location
TRIVY_RAW_JSON_OUT="${TRIVY_DIR}/trivy-results.json"
TRIVY_FULL_JSON_OUT="${TRIVY_DIR}/trivy-full-results.json"

# The original script pointed to a 'results' directory, which doesn't exist. Pointing to the correct 'results-repo-scanning' directory.
trivy fs . --format json --output "${TRIVY_RAW_JSON_OUT}"
trivy fs . --scanners vuln,misconfig,secret,license --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL --ignore-unfixed=false --format json --output "${TRIVY_FULL_JSON_OUT}"

jq -r '
[
  .Results[].Vulnerabilities[]?
  | {
      cve: .VulnerabilityID,
      severity: (.Severity | ascii_downcase),
      package: .PkgName,
      version: .InstalledVersion,
      title: .Title,
      sevnum:
        (if (.Severity | ascii_downcase) == "critical" then 1
         elif (.Severity | ascii_downcase) == "high" then 2
         elif (.Severity | ascii_downcase) == "medium" then 3
         elif (.Severity | ascii_downcase) == "low" then 4
         else 5 end)
    }
]
| sort_by(.sevnum)
| (["CVE","Severity","Package","Version","Title","Severity-Number"],
   (.[] | [.cve,.severity,.package,.version,.title,.sevnum]))
| @csv
' "${TRIVY_FULL_JSON_OUT}" > "${TRIVY_DIR}/trivy_sorted.csv"

#############
# syft + grype 
#############
# This section is wrapped in a subshell to contain the 'cd' command,
# preventing it from affecting subsequent parts of the script.
(
    echo "Running Syft and Grype..."
    # The original script pointed to a 'results' directory, which doesn't exist. Pointing to the correct 'results-repo-scanning' directory.
    SYFT_RAW_OUT="${SYFT_GRYPE_DIR}/syft-sbom.json"
    SYFT_FULL_OUT="${SYFT_GRYPE_DIR}/syft-sbom-full.json"
    syft dir:. -o json > "${SYFT_RAW_OUT}"
    syft dir:. -o json --scope all-layers --catalogers all > "${SYFT_FULL_OUT}"

    # Changing directory as requested for grype compatibility
    cd "${SYFT_GRYPE_DIR}"
    grype sbom:syft-sbom-full.json -o json > grype-results.json

    # Fixing potential jq error by adding a fallback for the CVE identifier
    jq -r '
    [
      .matches[]
      | {
          cve: (
            if .vulnerability.epss and (.vulnerability.epss | length > 0) and .vulnerability.epss[0].cve then
              .vulnerability.epss[0].cve
            else
              .vulnerability.id
            end
          ),
          severity: (.vulnerability.severity | ascii_downcase),
          package: .artifact.name,
          version: .artifact.version,
          title: .vulnerability.description,
          sevnum:
            (if (.vulnerability.severity | ascii_downcase) == "critical" then 1
             elif (.vulnerability.severity | ascii_downcase) == "high" then 2
             elif (.vulnerability.severity | ascii_downcase) == "medium" then 3
             elif (.vulnerability.severity | ascii_downcase) == "low" then 4
             else 5 end)
        }
    ]
    | sort_by(.sevnum)
    | (["CVE","Severity","Package","Version","Title","Severity-Number"],
       (.[] | [.cve,.severity,.package,.version,.title,.sevnum]))
    | @csv
    ' grype-results.json > grype_sorted.csv
)

echo "SCA script finished successfully."


