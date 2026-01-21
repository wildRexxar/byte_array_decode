package org.example;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

public class ByteArrayUtilityImpl implements ByteArrayUtility {

    public final static String INPUT_FILENAME = "input.txt";
    public final static String OUTPUT_FILENAME = "output.txt";
    private static final int BYTES_PER_LINE = 16;

    @Override
    public void byteArrayToHex() {
        try {
            List<Integer> byteArray = getByteList(INPUT_FILENAME);

            String hex = byteArrayToHex(byteArray);

            String formattedHex = formatHexWithLines(byteArray);
            String continuousHex = byteArrayToContinuousHex(byteArray);
            saveToFile(OUTPUT_FILENAME, formattedHex);
            saveToFile("continuous_" + OUTPUT_FILENAME, continuousHex);
            saveToFile("hex_" + OUTPUT_FILENAME, hex);

            Asn1Decode asn1Decode = new Asn1DecodeImpl();
            byte[] data = toByteArray(byteArray);
            saveToFile("asn1_decoded.txt", asn1Decode.decodeAsn1Structure(data));

            printCertificateInfo(byteArray);

            createPemFile(byteArray);

        } catch (Exception e) {
            System.err.println("Ошибка при конвертации: " + e.getMessage());
            e.printStackTrace();
        }
    }

    private byte[] toByteArray(List<Integer> integerList) {
        byte[] result = new byte[integerList.size()];
        for (int i = 0; i < integerList.size(); i++) {
            result[i] = integerList.get(i).byteValue();
        }
        return result;
    }

    private List<Integer> getByteList(String path) {
        List<Integer> list;
        try (BufferedReader reader = new BufferedReader(new FileReader(path))) {
            String line;
            StringBuilder content = new StringBuilder();

            while ((line = reader.readLine()) != null) {
                content.append(line.trim());
            }
            String[] byteStrings = content.toString()
                    .replaceAll("\\s+", "")
                    .split(",");

            list = Arrays.stream(byteStrings)
                    .filter(s -> !s.isEmpty())
                    .map(Integer::parseInt)
                    .collect(Collectors.toList());
        } catch (IOException e) {
            System.err.println("Ошибка чтения файла " + path + ": " + e.getMessage());
            throw new RuntimeException(e);
        } catch (NumberFormatException e) {
            System.err.println("Ошибка формата чисел в файле: " + e.getMessage());
            throw new RuntimeException(e);
        }
        return list;
    }

    private String byteArrayToHex(List<Integer> integerList) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < integerList.size(); i++) {
            sb.append(String.format("%02X", integerList.get(i) & 0xFF));
            if ((i + 1) % BYTES_PER_LINE == 0) {
                sb.append("\n");
            } else {
                sb.append(" ");
            }
        }
        return sb.toString();
    }

    private String byteArrayToContinuousHex(List<Integer> integerList) {
        StringBuilder sb = new StringBuilder();
        integerList.forEach(b -> sb.append(String.format("%02X", b & 0xFF)));
        return sb.toString();
    }

    private String formatHexWithLines(List<Integer> integerList) {
        StringBuilder result = new StringBuilder();
        StringBuilder hexLine = new StringBuilder();
        StringBuilder asciiLine = new StringBuilder();

        for (int i = 0; i < integerList.size(); i++) {
            int b = integerList.get(i) & 0xFF;

            hexLine.append(String.format("%02X ", b));

            asciiLine.append(b >= 32 && b <= 126 ? (char) b : '.');

            if ((i + 1) % BYTES_PER_LINE == 0 || i == integerList.size() - 1) {
                while (hexLine.length() < BYTES_PER_LINE * 3) {
                    hexLine.append(" ");
                }

                result.append(String.format("%08X:  %s %s\n",
                        i - (i % BYTES_PER_LINE),
                        hexLine.toString(),
                        asciiLine.toString()));

                hexLine = new StringBuilder();
                asciiLine = new StringBuilder();
            }
        }
        return result.toString();
    }

    private void saveToFile(String filename, String content) {
        try {
            Files.write(Paths.get(filename), content.getBytes(), StandardOpenOption.CREATE);
        } catch (IOException e) {
            System.err.println("Ошибка сохранения файла " + filename + ": " + e.getMessage());
        }
    }

    private void printCertificateInfo(List<Integer> byteList) {
        if (byteList.size() > 10) {
            if (byteList.get(0) == 0x30) {
                int secondByte = byteList.get(1) & 0xFF;
                if (secondByte > 0x80) {
                    int lengthBytes = secondByte - 0x80;
                }
            }
        }
    }

    private void createPemFile(List<Integer> byteList) {
        try {
            byte[] byteArray = new byte[byteList.size()];
            for (int i = 0; i < byteList.size(); i++) {
                byteArray[i] = byteList.get(i).byteValue();
            }
            String base64 = Base64.getEncoder().encodeToString(byteArray);
            StringBuilder pem = new StringBuilder();
            pem.append("-----BEGIN CERTIFICATE-----\n");
            for (int i = 0; i < base64.length(); i += 64) {
                int end = Math.min(i + 64, base64.length());
                pem.append(base64.substring(i, end)).append("\n");
            }
            pem.append("-----END CERTIFICATE-----\n");

            Files.write(Paths.get("certificate.pem"), pem.toString().getBytes(), StandardOpenOption.CREATE);

        } catch (Exception e) {
            System.err.println("Не удалось создать PEM файл: " + e.getMessage());
        }
    }

    @Override
    public void hexToByteArray() {
        try {
            String hexContent = readFileAsString(INPUT_FILENAME);
            List<Integer> byteList = hexStringToByteList(hexContent);

            StringBuilder result = new StringBuilder();
            for (int i = 0; i < byteList.size(); i++) {
                result.append(byteList.get(i));
                if (i < byteList.size() - 1) {
                    result.append(", ");
                }
                if ((i + 1) % 20 == 0) {
                    result.append("\n");
                }
            }
            saveToFile("bytes_" + OUTPUT_FILENAME, result.toString());
        } catch (Exception e) {
            System.err.println("Ошибка конвертации HEX: " + e.getMessage());
        }
    }

    private String readFileAsString(String path) throws IOException {
        return new String(Files.readAllBytes(Paths.get(path)));
    }

    private List<Integer> hexStringToByteList(String hexString) {
        List<Integer> result = new ArrayList<>();
        hexString = hexString.replaceAll("\\s+", "").toUpperCase();

        if (hexString.length() % 2 != 0) {
            throw new IllegalArgumentException("HEX строка должна иметь четное количество символов");
        }

        for (int i = 0; i < hexString.length(); i += 2) {
            String hexByte = hexString.substring(i, i + 2);
            result.add(Integer.parseInt(hexByte, 16));
        }
        return result;
    }

    @Override
    public void analyzeByteArray() {
        List<Integer> byteList = getByteList(INPUT_FILENAME);

        System.out.println("\n=== Анализ массива байтов ===");
        System.out.println("Общее количество байт: " + byteList.size());

        Map<Integer, Integer> frequency = new HashMap<>();
        byteList.forEach(b -> frequency.put(b, frequency.getOrDefault(b, 0) + 1));

        System.out.println("\nНаиболее частые байты:");
        frequency.entrySet().stream()
                .sorted(Map.Entry.<Integer, Integer>comparingByValue().reversed())
                .limit(10)
                .forEach(entry ->
                        System.out.printf("  0x%02X (%3d): %d раз\n",
                                entry.getKey(), entry.getKey(), entry.getValue()));

        int min = byteList.stream().min(Integer::compare).orElse(0);
        int max = byteList.stream().max(Integer::compare).orElse(0);
        System.out.println("\nДиапазон значений: " + min + " - " + max);

        if (byteList.size() > 4) {
            System.out.println("\nПроверка структуры:");
            System.out.println("Первый байт: 0x" + String.format("%02X", byteList.get(0)));
            System.out.println("Второй байт: 0x" + String.format("%02X", byteList.get(1)));

            if (byteList.get(0) == 0x30 && byteList.get(1) > 0x80) {
                System.out.println("DER-кодированная структура (сертификат)");
            }
        }
    }
}