from dataclasses import dataclass

from reader.struct import TLSExtension, vector
from tls.common import ExtensionType, NamedGroup

__all__ = ["SupportedGroups"]


@dataclass
class SupportedGroups(TLSExtension):
    extension_type = ExtensionType.supported_groups

    named_group_list: vector[2, NamedGroup]
