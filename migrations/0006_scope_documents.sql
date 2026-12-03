ALTER TABLE documents
    DROP CONSTRAINT IF EXISTS documents_doc_type_check;

ALTER TABLE documents
    ADD CONSTRAINT documents_doc_type_check
    CHECK (doc_type IN ('policy', 'guideline', 'sop', 'record', 'template', 'runbook', 'scope'));

ALTER TABLE organization_profile
    ADD COLUMN IF NOT EXISTS scope_document_id UUID REFERENCES documents(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_organization_profile_scope_document
    ON organization_profile (scope_document_id)
    WHERE scope_document_id IS NOT NULL;
