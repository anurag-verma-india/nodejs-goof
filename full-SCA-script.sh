#!/bin/env bash

# run from project root

#############
# Snyk
#############

snyk test --json > snyk-repo-results.json

jq -r '.vulnerabilities[] | [.identifiers.CVE[0], .severity, .packageName, .version, .title] | @csv' snyk-repo-results.json > snyk_results.csv

#############
# Trivy
#############

trivy fs . --format json --output ./results/trivy/trivy-results.json

trivy fs .   --scanners vuln,misconfig,secret,license   --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL   --ignore-unfixed=false   --format json   --output results/trivy/trivy-full-results.json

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
' results/trivy/trivy-full-results.json > results/trivy/trivy_sorted.csv

#############
# syft + grype 
#############

syft dir:. -o json > results/syft+grype/syft-sbom.json
syft dir:.   -o json   --scope all-layers   --catalogers all   > ./results/syft+grype/syft-sbom-full.json

cd ./results/syft+grype/
grype sbom:syft-sbom-full.json -o json > grype-results.json

jq -r '
[
  .matches[]
  | {
      cve: (
        if .vulnerability.epss[0].cve then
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


