# CM11 F04 image lineage and deletion disposition

Boot-volume launches use the generated BlockstorageClient.get_boot_volume API to read the referenced boot volume's image_id, then the generated ComputeClient.get_image API. The boot-volume OCID and derived image OCID are recorded in the launch-source control. No volume contents are read. Image lineage does not prove the currently installed software. An unavailable image ID or boot-volume source remains a review gap; failed volume reads remain collection errors. Metadata lookups may cross workload compartments if the referenced source resides elsewhere; approve this boundary in the scan plan.

## Exact deletion disposition

An OCI image lookup 404 is not proof of deletion. The image owner must independently establish deletion of the exact source image (e.g. approved deletion change, authoritative owner inventory and deletion event), and an independent reviewer must approve that evidence. Do not use this process to hide access failures, service outages, malformed responses or missing host inventory.

Create a restricted CSV with these exact headers (also provided in the header-only template):

```csv
tenancy_ocid,region,instance_ocid,image_ocid,disposition,image_owner,reviewer,approval_id,approval_date,expiration_date,evidence_reference
```

Use exact tenancy, region, instance and source-image OCIDs; disposition must be CONFIRMED-DELETED. Owner and reviewer must be different, dates must be current ISO YYYY-MM-DD, and approval ID and restricted evidence reference are required. No wildcards or duplicate instance/image pairs. The collector validates structure, scope and dates, not signatures or the truth of the owner's attestation. Review the referenced signed record before accepting evidence.

```bash
python3 python-sdk/cm11/cm11-01-software-installation-control.py \
  -r us-langley-1 --inventory-only \
  --image-dispositions /restricted/approved/image-dispositions.csv \
  -o /restricted/evidence/cm11
```

The pre-scan plan records the input hash and count. Only a matching current approval and a fresh get_image HTTP 404 with NotAuthorizedOrNotFound or NotFound can move the item to review_gaps.csv (IMAGE-DELETION-DISPOSITIONED). The original response status, code, request ID and message and approval metadata are retained in image_dispositions_applied.csv. The coverage ledger labels the read REVIEW-REQUIRED, never OK. The software row remains unknown provenance, not approved. Other errors continue to cause exit 3. An unused approval cannot change a successful read or an unrelated failure. Keep the approval file and its signatures in restricted storage.

Oracle API reference: https://docs.oracle.com/en-us/iaas/tools/python/latest/api/core/client/oci.core.BlockstorageClient.html

Oracle core IAM reference: https://docs.oracle.com/en-us/iaas/Content/Identity/Reference/corepolicyreference.htm — GetBootVolume requires VOLUME_INSPECT (inspect volumes); validate live policy and approved compartment scope.

## Date-ineligible records and read-only boundary

Expired and not-yet-valid rows are skipped and retained in image_dispositions_not_applied.csv with reason; input hash and counts retained. A fresh ambiguous 404 without a current applicable approval remains an error and exit 3. Invalid or inverted dates, duplicates, mismatched scope, missing fields and same owner/reviewer refuse startup. Do not delete images or modify OCI to obtain evidence. The optional Option B workload mode defers all image and boot-volume lookups to existing authorized owners; do not supply disposition files to that mode.
