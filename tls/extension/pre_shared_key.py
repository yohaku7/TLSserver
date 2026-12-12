from dataclasses import dataclass

from tls.common import ExtensionType, HandshakeType

# RFC8446 §4.2.11 を参照。

__all__ = [
    "PreSharedKeyClientHello",
    "PreSharedKeyServerHello",
    "PskIdentity",
    "PskBinderEntry",
]

from reader.struct import (TLSExtension, TLSObject, uint16, uint32, variable,
                           vector)


@dataclass
class PskIdentity(TLSObject):
    identity: variable[2]
    obfuscated_ticket_age: uint32


@dataclass
class PskBinderEntry(TLSObject):
    psk_binder_entry: variable[1]


# 実体は OfferedPsks である。
@dataclass
class PreSharedKeyClientHello(TLSExtension):
    extension_type = ExtensionType.pre_shared_key
    handshake_context = HandshakeType.client_hello

    identities: vector[2, PskIdentity]
    binders: vector[2, PskBinderEntry]

    @property
    def binder_truncate_length(self) -> int:
        """
        binder 値を計算するときに truncate するべきバイト長を計算する。
        :return: binders フィールドの、長さヘッダを含めたバイト長。
        """
        return 2 + sum(1 + len(binder.psk_binder_entry) for binder in self.binders)


@dataclass
class PreSharedKeyServerHello(TLSExtension):
    extension_type = ExtensionType.pre_shared_key
    handshake_context = HandshakeType.server_hello

    selected_identity: uint16
