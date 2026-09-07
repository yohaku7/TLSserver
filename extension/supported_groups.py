from dataclasses import dataclass

from common import NamedGroup, ExtensionType
from reader.struct import TLSExtension, vector


@dataclass
class SupportedGroups(TLSExtension):
    extension_type = ExtensionType.supported_groups

    named_group_list: vector[2, NamedGroup]
