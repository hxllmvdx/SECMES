// Wire IDs are defined by secmes.v1.Suite. No secret material crosses IPC.
export const options = [
  ["RC6", "Serpent"],
  ["ECB", "CBC", "PCBC", "CFB", "OFB", "CTR", "Random Delta"],
  ["Zeros", "PKCS7", "ANSI X.923", "ISO 10126"],
] as const;
export const labels = ["Алгоритм", "Режим шифрования", "Набивка"];
export type Suite = [number, number, number];
