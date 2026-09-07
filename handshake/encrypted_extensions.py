from dataclasses import dataclass

from reader.struct import TLSObject, variable


@dataclass
class EncryptedExtensions(TLSObject):
    extensions: variable[2]
