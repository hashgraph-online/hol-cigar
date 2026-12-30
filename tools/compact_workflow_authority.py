"""Private, in-memory authority retirement checks for development workflows."""
from __future__ import annotations

from typing import Any, Callable


class Authority:
    def __init__(self, owner: Any, sdk: Any, document: dict[str, Any], source: str,
                 provenance: dict[str, Any], name: str) -> None:
        self.sdk, self.document, self.source = sdk, document, source
        self.provenance, self.name = provenance, name
        self.revision = owner.source_revision(source)
        self.epoch = owner.capabilities()["epoch"]
        connection = self.grant(owner)
        self.private_config = connection.export()
        self.client = sdk.LocalContextClient(connection, timeout=15)
        self.context = self.client.compile(self.request())
        self.submission, self.review = self.reviews(owner, self.client, self.context)
        self.binding = owner.bind_execution(self.context["ticket"], self.submission,
            "local-development-effect", "1220" + "a" * 64, self.review)
        proposed = self.client.propose_source("pending-" + name, "notes",
            self.client.source_revision("notes"), [{"id": "pending-" + name, "source": "notes",
            "text": "UNADMITTED_SYNTHETIC_INPUT", "start_line": 1}])
        if proposed["outcome"]["status"] != "pending" or len(owner.proposal(proposed["proposal_id"])["documents"]) != 1:
            raise ValueError("PrivateAuthorityProposalRequired")
        self.proposal = proposed["proposal_id"]
        self.transaction = owner.begin_source_replace(source, self.revision, provenance)
        if owner.append_source_documents(self.transaction, [{**document, "source": source,
            "id": "staged-" + name, "text": "UNCOMMITTED_SYNTHETIC_INPUT"}]) != 1:
            raise ValueError("PrivateAuthorityStagingRequired")
        if self.binding["epoch"] != self.epoch:
            raise ValueError("PrivateAuthorityBindingEpochRequired")

    def grant(self, owner: Any) -> Any:
        return owner.grant({"id": "workflow-" + self.name, "allowed_sources": ["small", "corpus", "notes"],
            "writable_sources": ["notes"], "policy_revision": "synthetic-local-workflow"},
            limits={"max_proposal_documents": 8})

    def request(self) -> dict[str, Any]:
        return {"query": "", "required": [self.document["id"]], "allowed": [self.document["id"]],
                "max_tokens": 1024, "max_blocks": 1}

    def reviews(self, owner: Any, client: Any, context: Any) -> tuple[Any, Any]:
        draft = {"snapshot_id": context["context"]["snapshot"]["id"], "claims": [{
            "text": self.document["text"], "citations": [self.document["id"]], "confidence_bps": 9900}]}
        submission = client.submit_answer(context["ticket"], draft)
        review = {"authority_revision": "synthetic-local-review", "reviews": [
            {"claim_key": key, "verdict": "supported"} for key in owner.submission(context["ticket"])["review_keys"]],
            "policy": {}}
        if owner.check_answer(context["ticket"], submission, review["reviews"])["assessment"]["decision"] != "release":
            raise ValueError("PrivateAuthorityReviewRequired")
        return submission, review

    def check(self, owner: Any) -> dict[str, Any]:
        revision = owner.source_revision(self.source)
        if revision["version"] != self.revision["version"] or revision["epoch"] == self.revision["epoch"]:
            raise ValueError("EqualVersionFreshAuthorityRequired")
        stale = self.sdk.LocalContextClient(self.sdk.LocalBrokerConnection.from_config({**self.private_config,
            "port": owner.capabilities()["port"]}), timeout=5)
        fresh = self.sdk.LocalContextClient(self.grant(owner), timeout=15)
        result: dict[str, Any] = {"old_revision": self.revision, "revision": revision, "refusals": [],
            "external_effect_executed": False}
        primary = None

        def refused(name: str, code: str, callback: Callable[[], Any]) -> None:
            try:
                callback()
            except self.sdk.LocalBrokerError as error:
                if error.code != code or (name == "old-grant" and error.dispatched is not False):
                    raise ValueError("RetiredAuthorityDisposition") from error
                result["refusals"].append({"stage": name, "code": error.code, "dispatched": error.dispatched})
                return
            raise ValueError("RetiredAuthorityAccepted")

        try:
            refused("old-grant", "Transport", lambda: stale.compile(self.request()))
            refused("old-ticket", "AccessDenied", lambda: fresh.revalidate(self.context["ticket"]))
            refused("old-submission", "AccessDenied", lambda: owner.submission(self.context["ticket"]))
            refused("old-review-ticket", "AccessDenied", lambda: owner.check_answer(self.context["ticket"], self.submission, self.review["reviews"]))
            refused("old-effect-binding", "AccessDenied", lambda: owner.take_execution_handoff(self.binding, self.review))
            refused("old-agent-proposal", "AccessDenied", lambda: fresh.proposal_status("pending-" + self.name))
            refused("old-host-proposal", "AccessDenied", lambda: owner.proposal(self.proposal))
            refused("old-staging", "Stale", lambda: owner.commit_source_replace(self.transaction))
            refused("old-source-revision", "Conflict", lambda: owner.replace_source(self.source, self.revision, [], self.provenance))
            if owner.abort_source_replace(self.transaction) is not False:
                raise ValueError("RetiredStagingRevived")
            context = fresh.compile(self.request())
            submission, review = self.reviews(owner, fresh, context)
            refused("old-review-keys", "InvalidInput", lambda: owner.check_answer(context["ticket"], submission, self.review["reviews"]))
            binding = owner.bind_execution(context["ticket"], submission, "local-fresh-effect", "1220" + "b" * 64, review)
            handoff = owner.take_execution_handoff(binding, review)
            if handoff["binding"] != binding or handoff["checked"]["assessment"]["decision"] != "release":
                raise ValueError("FreshLocalHandoffRequired")
            refused("second-new-handoff", "Conflict", lambda: owner.take_execution_handoff(binding, review))
            fresh.forget_ticket(context["ticket"])
            result.update(status="verified-local-authority-retirement", fresh_review_release=True,
                          fresh_handoff_consumed_once=True, old_staging_abort=False)
            return result
        except BaseException as error:
            primary = error
            raise
        finally:
            failures = []
            for client in (fresh, stale, self.client):
                try:
                    client.close()
                except Exception as error:
                    failures.append(type(error).__name__)
            if failures:
                result["client_cleanup_errors"] = failures
                if primary is None:
                    raise ValueError("AuthorityClientCleanupIncomplete")
