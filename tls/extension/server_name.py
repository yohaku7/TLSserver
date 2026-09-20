# -*- coding: UTF-8 -*-
from dataclasses import dataclass

from reader.struct import TLSExtension, TLSObject, uint8, variable, vector
from tls.common import ExtensionType

__all__ = ["ServerName", "ServerNameList"]


@dataclass
class ServerName(TLSObject):
    name_type: uint8
    name: variable[2]


@dataclass
class ServerNameList(TLSExtension):
    extension_type = ExtensionType.server_name

    server_name_list: vector[2, ServerName]
