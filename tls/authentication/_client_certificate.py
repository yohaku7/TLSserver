from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import \
    decode_dss_signature

from crypto.ecc import signature
from crypto.ecc.curve import SECP256R1
from crypto.ecc.point import ECPoint
from crypto.ecc.validation import ecc_partial_public_key_validation
from crypto.hash import HashAlgorithm
from tls.handshake import CertificateEntry

__all__ = ["TLSClientCertificate"]


class TLSClientCertificate:
    def __init__(self, certificate_list: list[CertificateEntry]):
        certs = [
            x509.load_der_x509_certificate(entry.cert_data)
            for entry in certificate_list
        ]
        self.client_cert = certs[0]
        self.public_key = self.client_cert.public_key()

    def verify(
        self,
        verify_input: bytes,
        client_signature: bytes,
        hash_algorithm: HashAlgorithm,
    ) -> bool:
        assert isinstance(self.public_key, ec.EllipticCurvePublicKey)
        assert self.public_key.curve.name == "secp256r1"
        point = ECPoint(
            x=self.public_key.public_numbers().x,
            y=self.public_key.public_numbers().y,
        )
        if (
            ec_public_key := ecc_partial_public_key_validation(point, SECP256R1)
        ) is None:
            return False
        r, s = decode_dss_signature(client_signature)
        sign = signature.ECDSASignature(r, s)
        if not signature.verify(ec_public_key, verify_input, sign, hash_algorithm):
            return False
        return True
