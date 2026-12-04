"""P2P networking package. Protocol import must not load the chain writer."""

from .protocol import Message, MessageType

__all__ = ["Message", "MessageType", "P2PNode", "PeerHealth", "PeerHealthBook"]


def __getattr__(name: str):
    if name == "P2PNode":
        from .node import P2PNode
        return P2PNode
    if name in ("PeerHealth", "PeerHealthBook"):
        from .health import PeerHealth, PeerHealthBook
        return {"PeerHealth": PeerHealth, "PeerHealthBook": PeerHealthBook}[name]
    raise AttributeError(name)
