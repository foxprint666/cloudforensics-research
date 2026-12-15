"""Multi-Agent Delegation Orchestrator for Architecture 03."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from uuid import UUID, uuid4

import httpx

from architecture_03.shared.models.events import (
    DelegationCreateRequest,
    DelegationRecord,
    DelegationStatus,
    RevocationReason,
    RevokeBranchRequest,
    RevokeBranchResponse,
)

from .broker_client import BrokerClient
from .config import SimulatorConfig
from .dpop import DPoPKeyPair
from .gateway_client import GatewayCallOutcome, GatewayClient
from .keycloak_client import IssuedToken, KeycloakClient


@dataclass(frozen=True)
class DelegationNode:
    actor_name: str
    delegation_id: UUID
    parent_delegation_id: UUID | None
    root_delegation_id: UUID
    token: IssuedToken
    record: DelegationRecord
    dpop_key: DPoPKeyPair | None = None


@dataclass(frozen=True)
class DelegationTree:
    correlation_id: str
    human: DelegationNode
    agent_a: DelegationNode
    agent_b: DelegationNode
    agent_c: DelegationNode
    agent_d: DelegationNode

    def all_nodes(self) -> list[DelegationNode]:
        return [self.human, self.agent_a, self.agent_b, self.agent_c, self.agent_d]


class MultiAgentOrchestrator:
    """
    Orchestrates the 5-actor Architecture 03 delegation topology:
      Human (alice) -> Agent A -> Agent B -> Agent C (compromised branch)
                               -> Agent D (healthy sibling branch)
    """

    def __init__(
        self,
        config: SimulatorConfig | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.config = config or SimulatorConfig()
        self._owns_client = http_client is None
        self._http = http_client or httpx.AsyncClient(timeout=self.config.request_timeout_s)
        self.keycloak = KeycloakClient(self.config, self._http)
        self.broker = BrokerClient(self.config, self._http)
        self.gateway = GatewayClient(self.config, self._http)
        self.agent_keys: dict[str, DPoPKeyPair] = (
            {cid: DPoPKeyPair() for cid in self.config.clients}
            if self.config.use_dpop
            else {}
        )

    async def __aenter__(self) -> MultiAgentOrchestrator:
        return self

    async def __aexit__(self, *_: Any) -> None:
        if self._owns_client:
            await self._http.aclose()

    async def _register_hop(
        self,
        actor_name: str,
        token: IssuedToken,
        delegation_id: UUID,
        parent_delegation_id: UUID | None,
        root_delegation_id: UUID,
        act_chain: list[str],
        correlation_id: str,
        register_with_broker: bool,
        dpop_key: DPoPKeyPair | None = None,
    ) -> DelegationNode:
        dpop_jkt = token.claims.dpop_jkt or (dpop_key.jkt if dpop_key is not None else None)
        req = DelegationCreateRequest(
            delegation_id=delegation_id,
            parent_delegation_id=parent_delegation_id,
            root_delegation_id=root_delegation_id,
            child_identity=actor_name,
            subject=token.claims.sub,
            issuer=token.claims.iss,
            audience=token.claims.aud,
            token_jti=token.claims.jti,
            token_fingerprint_sha256=token.fingerprint_sha256,
            scope=token.claims.scope,
            act_chain=act_chain,
            dpop_jkt=dpop_jkt,
            issued_at=token.claims.issued_at,
            expires_at=token.claims.expires_at,
            correlation_id=correlation_id,
        )
        if register_with_broker:
            record = await self.broker.register_delegation(req)
        else:
            record = DelegationRecord(
                delegation_id=req.delegation_id,
                parent_delegation_id=req.parent_delegation_id,
                root_delegation_id=root_delegation_id,
                child_identity=req.child_identity,
                subject=req.subject,
                issuer=req.issuer,
                audience=req.audience,
                token_jti=req.token_jti,
                token_fingerprint_sha256=req.token_fingerprint_sha256,
                scope=req.scope,
                act_chain=req.act_chain,
                dpop_jkt=req.dpop_jkt,
                issued_at=req.issued_at,
                expires_at=req.expires_at,
                status=DelegationStatus.ACTIVE,
                correlation_id=req.correlation_id,
            )
        return DelegationNode(
            actor_name=actor_name,
            delegation_id=delegation_id,
            parent_delegation_id=parent_delegation_id,
            root_delegation_id=root_delegation_id,
            token=token,
            record=record,
            dpop_key=dpop_key,
        )

    async def build_delegation_tree(
        self,
        correlation_id: str | None = None,
        register_with_broker: bool = True,
    ) -> DelegationTree:
        """Mint real Keycloak OIDC + RFC 8693 tokens and register the full 5-node DAG."""
        corr = correlation_id or f"sim-{uuid4().hex[:12]}"
        key_a = self.agent_keys.get("agent-a")

        human_id = uuid4()
        human_tok = await self.keycloak.authenticate_human(dpop_key=key_a)
        human_node = await self._register_hop(
            actor_name=self.config.human_username,
            token=human_tok,
            delegation_id=human_id,
            parent_delegation_id=None,
            root_delegation_id=human_id,
            act_chain=[self.config.human_username],
            correlation_id=corr,
            register_with_broker=register_with_broker,
            dpop_key=key_a,
        )

        agent_a_id = uuid4()
        agent_a_tok = await self.keycloak.exchange_token(
            acting_client_id="agent-a",
            subject_token=human_tok.raw_token,
            target_audience="mcp-gateway",
            dpop_key=key_a,
        )
        agent_a_node = await self._register_hop(
            actor_name="agent-a",
            token=agent_a_tok,
            delegation_id=agent_a_id,
            parent_delegation_id=human_id,
            root_delegation_id=human_id,
            act_chain=[self.config.human_username, "agent-a"],
            correlation_id=corr,
            register_with_broker=register_with_broker,
            dpop_key=key_a,
        )

        agent_b_id = uuid4()
        agent_b_tok = await self.keycloak.exchange_token(
            acting_client_id="agent-a",
            subject_token=agent_a_tok.raw_token,
            target_audience="agent-b",
            dpop_key=key_a,
        )
        agent_b_node = await self._register_hop(
            actor_name="agent-b",
            token=agent_b_tok,
            delegation_id=agent_b_id,
            parent_delegation_id=agent_a_id,
            root_delegation_id=human_id,
            act_chain=[self.config.human_username, "agent-a", "agent-b"],
            correlation_id=corr,
            register_with_broker=register_with_broker,
            dpop_key=key_a,
        )

        agent_d_id = uuid4()
        agent_d_tok = await self.keycloak.exchange_token(
            acting_client_id="agent-a",
            subject_token=agent_a_tok.raw_token,
            target_audience="agent-d",
            dpop_key=key_a,
        )
        agent_d_node = await self._register_hop(
            actor_name="agent-d",
            token=agent_d_tok,
            delegation_id=agent_d_id,
            parent_delegation_id=agent_a_id,
            root_delegation_id=human_id,
            act_chain=[self.config.human_username, "agent-a", "agent-d"],
            correlation_id=corr,
            register_with_broker=register_with_broker,
            dpop_key=key_a,
        )

        agent_c_id = uuid4()
        agent_c_tok = await self.keycloak.exchange_token(
            acting_client_id="agent-b",
            subject_token=agent_b_tok.raw_token,
            target_audience="agent-c",
            dpop_key=agent_b_node.dpop_key,
        )
        agent_c_node = await self._register_hop(
            actor_name="agent-c",
            token=agent_c_tok,
            delegation_id=agent_c_id,
            parent_delegation_id=agent_b_id,
            root_delegation_id=human_id,
            act_chain=[self.config.human_username, "agent-a", "agent-b", "agent-c"],
            correlation_id=corr,
            register_with_broker=register_with_broker,
            dpop_key=agent_b_node.dpop_key,
        )

        return DelegationTree(
            correlation_id=corr,
            human=human_node,
            agent_a=agent_a_node,
            agent_b=agent_b_node,
            agent_c=agent_c_node,
            agent_d=agent_d_node,
        )

    async def exchange_child_branch(
        self,
        parent_node: DelegationNode,
        acting_client_id: str,
        child_name: str,
        target_audience: str,
        correlation_id: str,
        register_with_broker: bool = True,
    ) -> DelegationNode:
        """Mint and optionally register an additional child delegation hop from an existing node."""
        child_id = uuid4()
        child_tok = await self.keycloak.exchange_token(
            acting_client_id=acting_client_id,
            subject_token=parent_node.token.raw_token,
            target_audience=target_audience,
            dpop_key=parent_node.dpop_key,
        )
        return await self._register_hop(
            actor_name=child_name,
            token=child_tok,
            delegation_id=child_id,
            parent_delegation_id=parent_node.delegation_id,
            root_delegation_id=parent_node.root_delegation_id,
            act_chain=[*parent_node.record.act_chain, child_name],
            correlation_id=correlation_id,
            register_with_broker=register_with_broker,
            dpop_key=parent_node.dpop_key,
        )

    async def call_tool_as(
        self,
        node: DelegationNode,
        tool_name: str = "get_status",
        arguments: dict[str, Any] | None = None,
        correlation_id: str | None = None,
    ) -> GatewayCallOutcome:
        corr = correlation_id or f"call-{node.actor_name}-{uuid4().hex[:8]}"
        return await self.gateway.call_tool(
            raw_token=node.token.raw_token,
            tool_name=tool_name,
            arguments=arguments,
            correlation_id=corr,
            delegation_id=node.delegation_id,
            dpop_key=node.dpop_key,
        )

    async def revoke_node(
        self,
        node: DelegationNode,
        reason: RevocationReason = RevocationReason.PROMPT_INJECTION,
        initiated_by: str = "soc-analyst",
        include_target: bool = True,
        correlation_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> RevokeBranchResponse:
        corr = correlation_id or node.record.correlation_id
        req = RevokeBranchRequest(
            target_delegation_id=node.delegation_id,
            target_jti=node.token.claims.jti,
            include_target=include_target,
            reason=reason,
            initiated_by=initiated_by,
            correlation_id=corr,
            idempotency_key=idempotency_key or f"rev-{node.delegation_id}",
        )
        return await self.broker.revoke_branch(req)
