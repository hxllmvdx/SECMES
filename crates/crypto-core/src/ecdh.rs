use num_bigint::BigUint;
use zeroize::Zeroizing;

use crate::errors::CryptoError;

/// Параметры кривой P-256: y^2 = x^3 + a*x + b (mod p), базовая точка G, порядок n.
pub struct CurveParams {
    pub p: BigUint,
    pub a: BigUint,
    pub b: BigUint,
    pub gx: BigUint,
    pub gy: BigUint,
    pub n: BigUint,
}

impl CurveParams {
    /// Константы P-256 (hex из `https://std.neuromancer.sk/nist/P-256/`).
    pub fn p256() -> Self {
        Self {
            p: BigUint::parse_bytes(
                b"FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
                16,
            )
            .unwrap(),
            a: BigUint::parse_bytes(
                b"FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC",
                16,
            )
            .unwrap(),
            b: BigUint::parse_bytes(
                b"5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B",
                16,
            )
            .unwrap(),
            gx: BigUint::parse_bytes(
                b"6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296",
                16,
            )
            .unwrap(),
            gy: BigUint::parse_bytes(
                b"4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5",
                16,
            )
            .unwrap(),
            n: BigUint::parse_bytes(
                b"FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
                16,
            )
            .unwrap(),
        }
    }
}

/// Точка на эллиптической кривой (аффинные координаты) или бесконечность.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EcPoint {
    Infinity,
    Affine { x: BigUint, y: BigUint },
}

/// Публичный ключ ECDH — точка на кривой.
#[derive(Clone, Debug)]
pub struct EcdhPublicKey(pub EcPoint);

/// Приватный ключ ECDH — скаляр 1..n-1.
#[derive(Clone)]
pub struct EcdhPrivateKey {
    secret: Zeroizing<[u8; 32]>,
    public: EcdhPublicKey,
}
// Only for encrypted device snapshots. Never send private keys over IPC or gRPC.
#[cfg(feature = "local-state")]
impl serde::Serialize for EcdhPrivateKey {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serde::Serialize::serialize(&*self.secret, s)
    }
}
#[cfg(feature = "local-state")]
impl<'de> serde::Deserialize<'de> for EcdhPrivateKey {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ecdh::p256()
            .private_key(serde::Deserialize::deserialize(d)?)
            .map_err(serde::de::Error::custom)
    }
}
impl EcdhPrivateKey {
    pub fn public(&self) -> &EcdhPublicKey {
        &self.public
    }
}

// Jacobian (X:Y:Z) represents (X/Z², Y/Z³). Z=0 denotes infinity.
#[derive(Default)]
struct Jacobian {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}

pub struct Ecdh {
    curve: &'static CurveParams,
}

impl Ecdh {
    pub fn p256() -> Self {
        static P256: std::sync::LazyLock<CurveParams> = std::sync::LazyLock::new(CurveParams::p256);
        Self { curve: &P256 }
    }
    pub fn curve(&self) -> &CurveParams {
        self.curve
    }

    // ---- арифметика конечного поля (mod p) ----

    fn field_add(&self, a: &BigUint, b: &BigUint) -> BigUint {
        (a + b) % &self.curve.p
    }

    fn field_sub(&self, a: &BigUint, b: &BigUint) -> BigUint {
        assert!(
            a < &self.curve.p && b < &self.curve.p,
            "field_sub: operands must be field elements (< p)"
        );
        (a + &self.curve.p - b) % &self.curve.p
    }

    fn field_mul(&self, a: &BigUint, b: &BigUint) -> BigUint {
        (a * b) % &self.curve.p
    }

    fn field_inv(&self, a: &BigUint) -> BigUint {
        assert!(
            a % &self.curve.p != BigUint::from(0u8),
            "zero has no multiplicative inverse"
        );

        a.modpow(&(&self.curve.p - BigUint::new_const(2)), &self.curve.p)
    }

    // P-256 has a=-3. Standard dbl-2001-b and mixed addition, with common
    // factors cancelled. See https://www.hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-3.html
    fn double(&self, q: &Jacobian) -> Jacobian {
        if q.z == BigUint::ZERO || q.y == BigUint::ZERO {
            return Jacobian::default();
        }
        let p = &self.curve.p;
        let delta = self.field_mul(&q.z, &q.z);
        let gamma = self.field_mul(&q.y, &q.y);
        let beta4 = (&q.x * &gamma * 4u32) % p;
        let alpha = (self.field_sub(&q.x, &delta) * (&q.x + &delta) * 3u32) % p;
        let x = self.field_sub(&self.field_mul(&alpha, &alpha), &((&beta4 * 2u32) % p));
        let y = self.field_sub(
            &self.field_mul(&alpha, &self.field_sub(&beta4, &x)),
            &((&gamma * &gamma * 8u32) % p),
        );
        let z = (&q.y * &q.z * 2u32) % p;
        Jacobian { x, y, z }
    }

    fn add_affine(&self, q: &Jacobian, px: &BigUint, py: &BigUint) -> Jacobian {
        if q.z == BigUint::ZERO {
            return Jacobian {
                x: px.clone(),
                y: py.clone(),
                z: BigUint::ONE,
            };
        }
        let zz = self.field_mul(&q.z, &q.z);
        let h = self.field_sub(&self.field_mul(px, &zz), &q.x);
        let r = self.field_sub(&self.field_mul(py, &self.field_mul(&zz, &q.z)), &q.y);
        if h == BigUint::ZERO {
            return if r == BigUint::ZERO {
                self.double(q)
            } else {
                Jacobian::default()
            };
        }
        let hh = self.field_mul(&h, &h);
        let hhh = self.field_mul(&hh, &h);
        let v = self.field_mul(&q.x, &hh);
        let x = self.field_sub(
            &self.field_mul(&r, &r),
            &self.field_add(&hhh, &self.field_add(&v, &v)),
        );
        let y = self.field_sub(
            &self.field_mul(&r, &self.field_sub(&v, &x)),
            &self.field_mul(&q.y, &hhh),
        );
        let z = self.field_mul(&q.z, &h);
        Jacobian { x, y, z }
    }

    /// Left-to-right double-and-add with a single inversion at the end.
    /// Educational implementation: BigUint and the bit loop are variable-time.
    fn scalar_mul(&self, k: &BigUint, point: &EcPoint) -> EcPoint {
        let EcPoint::Affine { x, y } = point else {
            return EcPoint::Infinity;
        };
        let mut q = Jacobian::default();
        for bit in (0..k.bits()).rev() {
            q = self.double(&q);
            if k.bit(bit) {
                q = self.add_affine(&q, x, y)
            }
        }
        if q.z == BigUint::ZERO {
            return EcPoint::Infinity;
        }
        let inv = self.field_inv(&q.z);
        let inv2 = self.field_mul(&inv, &inv);
        EcPoint::Affine {
            x: self.field_mul(&q.x, &inv2),
            y: self.field_mul(&q.y, &self.field_mul(&inv2, &inv)),
        }
    }

    /// Проверка, что точка лежит на кривой (и не Infinity).
    pub fn is_on_curve(&self, point: &EcPoint) -> bool {
        match point {
            EcPoint::Infinity => false,
            EcPoint::Affine { x, y } => {
                if x >= &self.curve.p || y >= &self.curve.p {
                    return false;
                }

                let left = self.field_mul(y, y);

                let x_squared = self.field_mul(x, x);
                let x_cubed = self.field_mul(&x_squared, x);
                let ax = self.field_mul(&self.curve.a, x);
                let right = self.field_add(&self.field_add(&x_cubed, &ax), &self.curve.b);

                left == right
            }
        }
    }

    // ---- протокол ECDH ----

    pub fn private_key(&self, bytes: [u8; 32]) -> Result<EcdhPrivateKey, CryptoError> {
        let secret = Zeroizing::new(bytes);
        let k = BigUint::from_bytes_be(&*secret);
        if k == BigUint::ZERO || k >= self.curve.n {
            return Err(CryptoError::InvalidInput);
        }
        let g = EcPoint::Affine {
            x: self.curve.gx.clone(),
            y: self.curve.gy.clone(),
        };
        Ok(EcdhPrivateKey {
            secret,
            public: EcdhPublicKey(self.scalar_mul(&k, &g)),
        })
    }

    pub fn generate_keypair(&self) -> Result<EcdhPrivateKey, CryptoError> {
        for _ in 0..1024 {
            if let Ok(key) = self.private_key(crate::random()?) {
                return Ok(key);
            }
        }
        Err(CryptoError::Random)
    }

    /// Общий секрет: x-координата (private.secret * peer_public), 32 байта.
    pub fn shared_secret(
        &self,
        private: &EcdhPrivateKey,
        peer_public: &EcdhPublicKey,
    ) -> Result<[u8; 32], CryptoError> {
        if !self.is_on_curve(&peer_public.0) {
            return Err(CryptoError::InvalidPublicKey);
        }

        let point = self.scalar_mul(&BigUint::from_bytes_be(&*private.secret), &peer_public.0);
        let x = match point {
            EcPoint::Affine { x, .. } => x,
            EcPoint::Infinity => {
                return Err(CryptoError::Dh(
                    "got infinity point during calculation of shared_secret",
                ));
            }
        };

        let bytes = x.to_bytes_be();
        if bytes.len() > 32 {
            return Err(CryptoError::Dh("x is bigger than 32 bytes"));
        }

        let mut padded = [0u8; 32];
        padded[32 - bytes.len()..].copy_from_slice(&bytes);

        Ok(padded)
    }

    // ---- сериализация (SEC1) ----

    /// 0x04 || X(32) || Y(32), всего 65 байт.
    pub fn serialize_public(&self, key: &EcdhPublicKey) -> Result<Vec<u8>, CryptoError> {
        let (x, y) = match &key.0 {
            EcPoint::Affine { x, y } => (x, y),
            EcPoint::Infinity => return Err(CryptoError::Dh("cannot serialize point at infinity")),
        };

        let x_bytes = x.to_bytes_be();
        let y_bytes = y.to_bytes_be();

        if !self.is_on_curve(&key.0) {
            return Err(CryptoError::InvalidPublicKey);
        }

        let mut result = Vec::with_capacity(65);
        result.push(0x04);

        result.resize(33 - x_bytes.len(), 0);
        result.extend_from_slice(&x_bytes);

        result.resize(65 - y_bytes.len(), 0);
        result.extend_from_slice(&y_bytes);

        debug_assert_eq!(result.len(), 65);
        Ok(result)
    }

    /// Парсинг 65-байтового + валидация `is_on_curve`.
    pub fn deserialize_public(&self, bytes: &[u8]) -> Result<EcdhPublicKey, CryptoError> {
        if bytes.len() != 65 {
            return Err(CryptoError::Dh(
                "can't deserialize bytes, size is not equal to 65",
            ));
        }

        if bytes[0] != 0x04 {
            return Err(CryptoError::Dh(
                "bytes have invalid prefix, it's not equal to 0x04",
            ));
        }

        let point = EcPoint::Affine {
            x: BigUint::from_bytes_be(&bytes[1..33]),
            y: BigUint::from_bytes_be(&bytes[33..65]),
        };

        if !self.is_on_curve(&point) {
            return Err(CryptoError::InvalidPublicKey);
        }

        Ok(EcdhPublicKey(point))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generator_uses_full_scalar_buffer() {
        let key = Ecdh::p256().generate_keypair().unwrap();
        assert_ne!(&key.secret[..16], &[0; 16]);
    }
    /// n * G == Infinity — sanity-проверка порядка подгруппы.
    #[test]
    fn order_times_generator_is_infinity() {
        let ecdh = Ecdh::p256();
        let g = EcPoint::Affine {
            x: ecdh.curve().gx.clone(),
            y: ecdh.curve().gy.clone(),
        };
        let n = ecdh.curve().n.clone();
        assert_eq!(ecdh.scalar_mul(&n, &g), EcPoint::Infinity);
    }
}
