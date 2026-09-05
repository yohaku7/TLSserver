from asyncio import StreamReader

from record import TLSPlaintext


def read_plain_record(reader: StreamReader):
    record: TLSPlaintext
