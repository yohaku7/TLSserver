from abc import ABC
from dataclasses import dataclass, fields, is_dataclass
from typing import (Annotated, ClassVar, TypeAliasType, get_args, get_origin,
                    get_type_hints)

from reader import BytesReader
from reader._tls_enum import TLSIntEnum
from reader.struct._tls_annotations import Fixed, UInt, Variable, Vector
from tls.common import (AlertDescription, ExtensionType, HandshakeType,
                        TLSAlertException)

__all__ = [
    "TLSObject",
    "TLSHandshake",
    "TLSExtension",
]


def _read_field(reader: BytesReader, annotation):
    if isinstance(annotation, TypeAliasType):
        annotation = annotation.__value__

    origin = get_origin(annotation)
    args = get_args(annotation)

    if origin is ClassVar:
        return None
    if origin is Annotated:
        base = args[0]
        metadata = args[1]

        if isinstance(metadata, UInt):
            return reader.read_uint(metadata.size)
        if isinstance(metadata, Fixed):
            return reader.fixed(metadata.size)
        if isinstance(metadata, Variable):
            return reader.fixed(reader.read_uint(metadata.header_size))
        if isinstance(metadata, Vector):
            raw = reader.variable(metadata.header_size)
            element_type = metadata.element
            return _parse_vector(raw, element_type)

    if annotation is bytes:
        return reader.fixed(reader.remaining_length)

    if isinstance(annotation, type) and issubclass(annotation, TLSIntEnum):
        raw_value = reader.read_uint(annotation.byte_length())
        return annotation(raw_value)

    if isinstance(annotation, type) and hasattr(annotation, "from_reader"):
        return annotation.from_reader(reader)

    raise TypeError(f"unsupported TLS field: {annotation}")


def _write_field(value, annotation) -> bytes | None:
    if isinstance(annotation, TypeAliasType):
        annotation = annotation.__value__

    origin = get_origin(annotation)
    args = get_args(annotation)

    if origin is ClassVar:
        return None
    if origin is Annotated:
        base = args[0]
        metadata = args[1]

        if isinstance(metadata, UInt):
            return int(value).to_bytes(metadata.size, "big")
        if isinstance(metadata, Fixed):
            raw = bytes(value)
            if len(raw) != metadata.size:
                raise ValueError(f"Expected fixed size {metadata.size}, got {len(raw)}")
            return raw
        if isinstance(metadata, Variable):
            raw = bytes(value)
            header = len(raw).to_bytes(metadata.header_size, "big")
            return header + raw
        if isinstance(metadata, Vector):
            element_type = getattr(metadata, "element", base)
            content = b"".join(_write_field(elem, element_type) for elem in value)
            header = len(content).to_bytes(metadata.header_size, "big")
            return header + content

    if annotation is bytes:
        return bytes(value)

    if isinstance(value, TLSIntEnum):
        return int(value.value).to_bytes(value.byte_length(), "big")
    if isinstance(annotation, type) and issubclass(annotation, TLSIntEnum):
        return int(value).to_bytes(annotation.byte_length(), "big")

    if hasattr(value, "to_bytes") and callable(getattr(value, "to_bytes")):
        return value.to_bytes()

    raise TypeError(f"unsupported TLS field: {annotation}")


def _parse_vector(data: bytes, element_type) -> list:
    reader = BytesReader(data)
    result = []

    while reader.remaining_length > 0:
        field = _read_field(reader, element_type)
        result.append(field)

    return result


@dataclass
class TLSObject(ABC):
    def __init_subclass__(cls) -> None:
        super().__init_subclass__()
        if not is_dataclass(cls):
            dataclass(cls)

    @classmethod
    def from_bytes(cls, data: bytes):
        reader = BytesReader(data)
        obj = cls.from_reader(reader)
        if reader.remaining_length > 0:
            raise TLSAlertException(AlertDescription.decode_error)
        return obj

    @classmethod
    def from_reader(cls, reader: BytesReader, *, require_eof: bool = False):
        annotations = get_type_hints(cls, include_extras=True)
        values = {}

        try:
            for field in fields(cls):
                annotation = annotations[field.name]
                value = _read_field(reader, annotation)
                if value is None:
                    continue
                values[field.name] = value
        except EOFError:
            raise TLSAlertException(AlertDescription.decode_error)

        if require_eof and reader.remaining_length > 0:
            raise TLSAlertException(AlertDescription.decode_error)

        obj = cls(**values)
        obj.validate()

        return obj

    def to_bytes(self) -> bytes:
        annotations = get_type_hints(type(self), include_extras=True)
        result = []

        for field in fields(self):
            annotation = annotations[field.name]
            value = getattr(self, field.name)
            value = _write_field(value, annotation)
            if not value:
                continue
            result.append(value)

        return b"".join(result)

    def validate(self) -> None:
        pass


class TLSHandshake(TLSObject):
    handshake_type: ClassVar[HandshakeType]

    def to_bytes(self) -> bytes:
        content = super().to_bytes()
        length = len(content).to_bytes(3, "big")
        return self.handshake_type.to_bytes() + length + content


class TLSExtension(TLSObject):
    extension_type: ClassVar[ExtensionType]
    handshake_context: ClassVar[HandshakeType | None] = None

    _registry: ClassVar[
        dict[tuple[HandshakeType | None, ExtensionType], "TLSExtension"]
    ] = {}

    def __init_subclass__(cls) -> None:
        super().__init_subclass__()
        if hasattr(cls, "extension_type") and not getattr(
            cls, "__abstractmethods__", None
        ):
            key = (cls.handshake_context, cls.extension_type)
            cls._registry[key] = cls

    def _get_ext_type(self) -> ExtensionType:
        if hasattr(self, "_dynamic_extension_type"):
            return getattr(self, "_dynamic_extension_type")
        return self.extension_type

    @classmethod
    def from_bytes(cls, data: bytes, context: HandshakeType | None = None):
        reader = BytesReader(data)
        return cls.from_reader(reader, context)

    @classmethod
    def from_reader(cls, reader: BytesReader, context: HandshakeType | None = None):
        if cls is TLSExtension:
            # TLSExtension.from_reader は Extension のヘッダも含めて読む
            tag = ExtensionType.from_bytes(reader.fixed(2))
            length = int.from_bytes(reader.fixed(2), "big")
            value = reader.fixed(length)
            ext_cls = cls._registry.get((context, tag))
            if not ext_cls:
                ext_cls = cls._registry.get((None, tag))
            if not ext_cls:
                return UnknownExtension.create(tag, value)
            return ext_cls._from_value(value)
        return super().from_reader(reader)

    @classmethod
    def _from_value(cls, value: bytes):
        return cls.from_bytes(value)

    def to_bytes(self) -> bytes:
        value = super().to_bytes()
        ext_type = self._get_ext_type()
        length = len(value).to_bytes(2, "big")
        return ext_type.to_bytes() + length + value


@dataclass
class UnknownExtension(TLSExtension):
    _dynamic_extension_type: ExtensionType
    raw: bytes

    @classmethod
    def create(cls, ext_type: ExtensionType, value: bytes) -> "UnknownExtension":
        obj = cls(ext_type, value)
        cls.extension_type = ext_type
        return obj

    def to_bytes(self) -> bytes:
        length = len(self.raw).to_bytes(2, "big")
        return self._get_ext_type().to_bytes() + length + self.raw

    def __repr__(self) -> str:
        return (
            f"<UnknownExtension type={self._get_ext_type()} "
            f"length={len(self.raw)} value={self.raw}>"
        )
