package org.example;

import java.io.UnsupportedEncodingException;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

public class Asn1DecodeImpl implements Asn1Decode {

    private static final Map<String, String> OID_MAP = new HashMap<>();

    static {
        // PKCS OIDs
        OID_MAP.put("1.2.840.113549.1.7.1", "data (PKCS #7)");
        OID_MAP.put("1.2.840.113549.1.7.2", "signedData (PKCS #7)");
        OID_MAP.put("1.2.840.113549.1.9.1", "emailAddress (PKCS #9. Deprecated, use an altName extension instead)");
        OID_MAP.put("1.2.840.113549.1.9.2", "unstructuredName (PKCS #9)");
        OID_MAP.put("1.2.840.113549.1.9.3", "contentType (PKCS #9)");
        OID_MAP.put("1.2.840.113549.1.9.4", "messageDigest (PKCS #9)");
        OID_MAP.put("1.2.840.113549.1.9.5", "signingTime (PKCS #9)");
        OID_MAP.put("1.2.840.113549.1.9.15", "sMIMECapabilities (PKCS #9)");

        // X.520 DN OIDs
        OID_MAP.put("2.5.4.3", "commonName (X.520 DN component)");
        OID_MAP.put("2.5.4.5", "serialNumber (X.520 DN component)");
        OID_MAP.put("2.5.4.6", "countryName (X.520 DN component)");
        OID_MAP.put("2.5.4.7", "localityName (X.520 DN component)");
        OID_MAP.put("2.5.4.10", "organizationName (X.520 DN component)");
        OID_MAP.put("2.5.4.11", "organizationalUnitName (X.520 DN component)");
        OID_MAP.put("2.5.4.12", "title (X.520 DN component)");
        OID_MAP.put("2.5.4.13", "description (X.520 DN component)");
        OID_MAP.put("2.5.4.65", "pseudonym (X.520 DN component)");

        // X.509 extension OIDs
        OID_MAP.put("2.5.29.14", "subjectKeyIdentifier (X.509 extension)");
        OID_MAP.put("2.5.29.15", "keyUsage (X.509 extension)");
        OID_MAP.put("2.5.29.19", "basicConstraints (X.509 extension)");
        OID_MAP.put("2.5.29.31", "cRLDistributionPoints (X.509 extension)");
        OID_MAP.put("2.5.29.35", "authorityKeyIdentifier (X.509 extension)");
        OID_MAP.put("2.5.29.37", "extKeyUsage (X.509 extension)");

        // PKIX OIDs
        OID_MAP.put("1.3.6.1.5.5.7.1.1", "authorityInfoAccess (PKIX private extension)");
        OID_MAP.put("1.3.6.1.5.5.7.3.2", "clientAuth (PKIX key purpose)");
        OID_MAP.put("1.3.6.1.5.5.7.3.4", "emailProtection (PKIX key purpose)");
        OID_MAP.put("1.3.6.1.5.5.7.48.2", "caIssuers (PKIX subject/authority info access descriptor)");

        // GOST OIDs
        OID_MAP.put("1.2.643.7.1.1.1.1", "gost2012PublicKey256 (GOST R 34.10-2012 256 bit public key)");
        OID_MAP.put("1.2.643.7.1.1.2.2", "gost2012Digest256 (GOST R 34.11-2012 256 bit digest)");
        OID_MAP.put("1.2.643.7.1.1.2.3", "gost2012Digest512 (GOST R 34.11-2012 512 bit digest)");
        OID_MAP.put("1.2.643.7.1.1.3.3", "gost2012Signature512 (GOST R 34.10-2012 512 bit signature)");
        OID_MAP.put("1.2.643.2.2.9", "gostDigest (GOST R 34.11-94 digest)");
        OID_MAP.put("1.2.643.2.2.21", "gostCipher (GOST 28147-89 (symmetric key block cipher))");
        OID_MAP.put("1.2.643.2.2.36.0", "cryptoProSignXA (CryptoPro ell.curve XA for GOST R 34.10-2001)");

        // Misc OIDs
        OID_MAP.put("1.3.14.3.2.7", "desCBC");
        OID_MAP.put("2.16.840.1.101.3.4.1.2", "aes128-CBC (NIST Algorithm)");
        OID_MAP.put("2.16.840.1.101.3.4.1.22", "aes192-CBC (NIST Algorithm)");
        OID_MAP.put("2.16.840.1.101.3.4.1.42", "aes256-CBC (NIST Algorithm)");
        OID_MAP.put("1.2.840.113549.3.2", "rc2CBC (RSADSI encryptionAlgorithm)");
        OID_MAP.put("1.2.840.113549.3.7", "des-EDE3-CBC (RSADSI encryptionAlgorithm)");
        OID_MAP.put("1.3.6.1.4.1.311.10.3.12", "documentSigning (Microsoft extended key usage)");
        OID_MAP.put("1.3.6.1.4.1.311.80.1", "(Microsoft extended key usage)");
    }

    @Override
    public String decodeAsn1Structure(byte[] data) {
        try {
            return decodeAsn1(data, 0, data.length, 0);
        } catch (Exception e) {
            System.err.println("Ошибка декодирования ASN.1: " + e.getMessage());
            e.printStackTrace();
        }
        return null;
    }

    private String decodeAsn1(byte[] data, int offset, int length, int indent) throws UnsupportedEncodingException {
        StringBuilder result = new StringBuilder();
        int pos = offset;
        int endPos = offset + length;

        while (pos < endPos) {
            // Получаем TAG
            int tagByte = data[pos++] & 0xFF;
            int tagClass = (tagByte >> 6) & 0x03;
            boolean constructed = (tagByte & 0x20) != 0;
            int tagNumber = tagByte & 0x1F;

            if (tagNumber == 0x1F) {
                // Длинный TAG (больше 30)
                tagNumber = 0;
                while (true) {
                    int nextByte = data[pos++] & 0xFF;
                    tagNumber = (tagNumber << 7) | (nextByte & 0x7F);
                    if ((nextByte & 0x80) == 0) break;
                }
            }

            // Получаем длину
            int lenByte = data[pos++] & 0xFF;
            int contentLength;

            if (lenByte < 0x80) {
                contentLength = lenByte;
            } else {
                int lenBytesCount = lenByte & 0x7F;
                contentLength = 0;
                for (int i = 0; i < lenBytesCount; i++) {
                    contentLength = (contentLength << 8) | (data[pos++] & 0xFF);
                }
            }

            // Проверяем, не вышли ли за границы
            if (pos + contentLength > data.length) {
                contentLength = data.length - pos;
            }

            // Отступ для вложенности
            String indentStr = "  ".repeat(indent);
            String tagName = getTagName(tagClass, constructed, tagNumber);

            result.append(indentStr).append(tagName);

            // Обрабатываем контент в зависимости от типа
            if (constructed) {
                result.append(" (").append(contentLength).append(" byte)");
                if (contentLength > 0) {
                    result.append("\n").append(decodeAsn1(data, pos, contentLength, indent + 1));
                }
            } else {
                // Примитивные типы
                switch (tagNumber) {
                    case 0x01: // BOOLEAN
                        boolean boolValue = data[pos] != 0;
                        result.append(" ").append(boolValue);
                        break;

                    case 0x02: // INTEGER
                        BigInteger intValue = new BigInteger(Arrays.copyOfRange(data, pos, pos + contentLength));
                        result.append(" (").append(intValue.bitLength()).append(" bit) ").append(intValue.toString(16));
                        break;

                    case 0x03: // BIT STRING
                        int unusedBits = data[pos] & 0xFF;
                        result.append(" (").append((contentLength - 1) * 8 - unusedBits).append(" bit) ");
                        result.append(bytesToHex(Arrays.copyOfRange(data, pos + 1, pos + contentLength)).substring(0, Math.min(20, contentLength * 2)));
                        if (contentLength > 10) result.append("…");
                        break;

                    case 0x04: // OCTET STRING
                        result.append(" (").append(contentLength).append(" byte) ");
                        result.append(bytesToHex(Arrays.copyOfRange(data, pos, pos + Math.min(16, contentLength))));
                        if (contentLength > 16) result.append("…");
                        break;

                    case 0x05: // NULL
                        result.append(" null");
                        break;

                    case 0x06: // OBJECT IDENTIFIER
                        String oid = decodeOid(data, pos, contentLength);
                        result.append(" ").append(oid);
                        String oidDescription = OID_MAP.get(oid);
                        if (oidDescription != null) {
                            result.append(" ").append(oidDescription);
                        }
                        break;

                    case 0x0C: // UTF8String
                    case 0x13: // PrintableString
                    case 0x16: // IA5String
                        String strValue = new String(data, pos, contentLength,
                                tagNumber == 0x0C ? "UTF-8" : "ASCII");
                        result.append(" ").append(strValue);
                        break;

                    case 0x17: // UTCTime
                        String timeValue = new String(data, pos, contentLength, "ASCII");
                        result.append(" ").append(timeValue);
                        break;

                    case 0xA0: // CONTEXT SPECIFIC [0]
                    case 0xA1: // CONTEXT SPECIFIC [1]
                    case 0xA2: // CONTEXT SPECIFIC [2]
                    case 0xA3: // CONTEXT SPECIFIC [3]
                        result.append(" (").append(contentLength).append(" elem)");
                        if (contentLength > 0) {
                            result.append("\n").append(decodeAsn1(data, pos, contentLength, indent + 1));
                        }
                        break;

                    default:
                        result.append(" (").append(contentLength).append(" byte) ");
                        result.append(bytesToHex(Arrays.copyOfRange(data, pos, pos + Math.min(8, contentLength))));
                        if (contentLength > 8) result.append("…");
                        break;
                }
            }

            result.append("\n");
            pos += contentLength;
        }
        return result.toString();
    }

    private String bytesToHex(byte[] bytes) {
        StringBuilder hexString = new StringBuilder();
        for (byte b : bytes) {
            String hex = Integer.toHexString(0xFF & b);
            if (hex.length() == 1) {
                hexString.append('0');
            }
            hexString.append(hex);
        }
        return hexString.toString();
    }

    private String decodeOid(byte[] data, int offset, int length) {
        StringBuilder oid = new StringBuilder();
        int firstByte = data[offset] & 0xFF;
        oid.append(firstByte / 40).append(".").append(firstByte % 40);

        long value = 0;
        for (int i = 1; i < length; i++) {
            int b = data[offset + i] & 0xFF;
            value = (value << 7) | (b & 0x7F);
            if ((b & 0x80) == 0) {
                oid.append(".").append(value);
                value = 0;
            }
        }

        return oid.toString();
    }

    private String getTagName(int tagClass, boolean constructed, int tagNumber) {
        String className;
        switch (tagClass) {
            case 0: className = "UNIVERSAL"; break;
            case 1: className = "APPLICATION"; break;
            case 2: className = "CONTEXT"; break;
            case 3: className = "PRIVATE"; break;
            default: className = "UNKNOWN";
        }

        if (tagClass == 0) {
            switch (tagNumber) {
                case 0x01: return "BOOLEAN";
                case 0x02: return "INTEGER";
                case 0x03: return "BIT STRING";
                case 0x04: return "OCTET STRING";
                case 0x05: return "NULL";
                case 0x06: return "OBJECT IDENTIFIER";
                case 0x0C: return "UTF8String";
                case 0x13: return "PrintableString";
                case 0x16: return "IA5String";
                case 0x17: return "UTCTime";
                case 0x30: return "SEQUENCE";
                case 0x31: return "SET";
                default: return "UNIVERSAL " + tagNumber;
            }
        } else if (tagClass == 2) {
            return "[" + tagNumber + "]";
        } else {
            return className + " " + tagNumber;
        }
    }
}