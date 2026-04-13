import React, { useState } from 'react';
import { 
  Lock, Unlock, Shield, Copy, AlertCircle, ChevronRight, 
  Calculator, Binary, Hash, Layers, Key, BookOpen
} from 'lucide-react';

// ==================== HẰNG SỐ CHUẨN AES/DES (TỪ FILE C++) ====================

const SBOX_AES = [
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
  0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
  0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
  0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
  0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
  0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
  0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
  0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
  0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
  0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
  0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
  0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
  0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
  0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
  0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
  0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
];

const AES_RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36];

const DES_TABLES = {
  IP: [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7],
  FP: [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25],
  PC1: [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4],
  PC2: [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32],
  E: [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1],
  P: [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25],
  S: [
    [[14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7],[0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8],[4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0],[15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13]],
    [[15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10],[3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5],[0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15],[13,8,10,1,3,15,4,2,11,6,7,12,0,5,14]],
    [[10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8],[13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1],[13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7],[1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12]],
    [[7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15],[13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9],[10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4],[3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14]],
    [[2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9],[14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6],[4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14],[11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3]],
    [[12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11],[10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8],[9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6],[4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13]],
    [[4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1],[13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6],[1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2],[6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12]],
    [[13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7],[1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2],[7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8],[2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]]
  ],
  SHIFTS: [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
};

// ==================== HÀM TOÁN HỌC & ENGINE ====================

const CHAPTERS = [
  {
    
    title: "Chương 1-3: Số học đồng dư & Cổ điển",
    algorithms: [
      { id: 'caesar', name: 'Caesar Cipher', inputs: ['text', 'key_n'] },
      { id: 'vigenere', name: 'Vigenère (Repeating Key)', inputs: ['text', 'key_str'] },
      { id: 'vigenere_auto', name: 'Vigenère (Autokey)', inputs: ['text', 'key_str'] },
      { id: 'playfair', name: 'Playfair Cipher', inputs: ['text', 'key_str'] },
      { id: 'railfence', name: 'Rail Fence Cipher', inputs: ['text', 'key_n'] },
      { id: 'monoalphabetic', name: 'Monoalphabetic Cipher', inputs: ['text', 'key_str'] },
      { id: 'mod_pow', name: 'Lũy thừa Modulo', inputs: ['a_base', 'm_exp', 'n_mod'] },
      { id: 'mod_inv', name: 'Nghịch đảo Modulo', inputs: ['a_base', 'n_mod'] },
      { id: 'euler', name: 'Hàm số Euler Phi(n)', inputs: ['n_mod'] },
      { id: 'crt_system', name: 'Hệ PT Đồng dư (CRT)', inputs: ['a_str', 'n_str'] },
      { id: 'crt_pow', name: 'Lũy thừa Modulo (CRT)', inputs: ['a_base', 'm_exp', 'p_val', 'q_val'] },
      { id: 'primitive_root', name: 'Kiểm tra Căn nguyên thủy', inputs: ['a_base', 'n_mod'] },
      { id: 'discrete_log', name: 'Logarithm Rời rạc', inputs: ['a_base', 'b_val', 'n_mod'] },
      { id: 'mod_expr', name: 'Biểu thức Modulo', inputs: ['expr_str', 'n_mod'] },
    ]
  },
  {
    title: "Chương 4: Mã khối hiện đại",
    algorithms: [
      { id: 'aes', name: 'AES-128 (Engine chuẩn)', inputs: ['hex_m', 'hex_k'] },
      { id: 'des', name: 'DES (Engine chuẩn)', inputs: ['hex_m', 'hex_k'] },
    ]
  },
  {
    title: "Chương 5: Mã công khai",
    algorithms: [
      { id: 'rsa', name: 'Hệ mã RSA', inputs: ['p_val', 'q_val', 'e_val', 'm_number'] },
      { id: 'elgamal', name: 'Hệ mã ElGamal', inputs: ['p_val', 'a_root', 'x_private', 'k_random', 'm_number', 'c1_val', 'c2_val'] },
      { id: 'dsa', name: 'DSA - Digital Signature', inputs: ['p_val', 'q_val', 'h_val', 'x_private', 'k_random', 'm_number', 'r_val', 's_val', 'y_public'] },
    ]
  },
  {
    title: "Chương 6: Quản lý khóa",
    algorithms: [
      { id: 'diffie', name: 'Trao đổi khóa Diffie-Hellman', inputs: ['p_val', 'a_root', 'xa_private', 'xb_private'] },
    ]
  }
];

const App = () => {
  const [algo, setAlgo] = useState('aes');
  const [formData, setFormData] = useState({});
  const [output, setOutput] = useState('');
  const [details, setDetails] = useState('');
  const [mode, setMode] = useState('encrypt');
  const [isSidebarOpen, setIsSidebarOpen] = useState(false);
  const [error, setError] = useState('');

  // --- MATH HELPERS (ES2015 BigInt) ---
  const power = (base, exp, mod) => {
    let res = BigInt(1);
    let b = BigInt(base || 0) % BigInt(mod || 1);
    let e = BigInt(exp || 0);
    let m = BigInt(mod || 1);
    while (e > BigInt(0)) {
      if (e % BigInt(2) === BigInt(1)) res = (res * b) % m;
      b = (b * b) % m;
      e = e / BigInt(2);
    }
    return res;
  };

  const getModInverse = (a, m) => {
    let m0 = BigInt(m), t, q;
    let x0 = BigInt(0), x1 = BigInt(1);
    let aa = BigInt(a), mm = BigInt(m);
    if (mm === BigInt(1)) return BigInt(0);
    while (aa > BigInt(1)) {
      if (mm === BigInt(0)) return BigInt(0);
      q = aa / mm;
      t = mm; mm = aa % mm; aa = t;
      t = x0; x0 = x1 - q * x0; x1 = t;
    }
    if (x1 < BigInt(0)) x1 += m0;
    return x1;
  };

  // --- CRYPTO ENGINES ---

  const runAES = (hexM, hexK, isEncrypt) => {
    const hexToArr = (h) => h.replace(/\s/g, '').match(/.{2}/g).map(x => parseInt(x, 16));
    const gmul = (a, b) => {
      let p = 0;
      for (let i = 0; i < 8; i++) {
        if (b & 1) p ^= a;
        let hi = a & 0x80;
        a <<= 1;
        if (hi) a ^= 0x1b;
        b >>= 1;
      }
      return p & 0xff;
    };
    const subBytes = (s) => s.map(b => SBOX_AES[b]);
    const shiftRows = (s) => [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3], s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]];
    const mixColumns = (s) => {
      let ns = new Array(16);
      for (let i = 0; i < 4; i++) {
        let c = s.slice(i * 4, i * 4 + 4);
        ns[i * 4 + 0] = gmul(c[0], 2) ^ gmul(c[1], 3) ^ c[2] ^ c[3];
        ns[i * 4 + 1] = c[0] ^ gmul(c[1], 2) ^ gmul(c[2], 3) ^ c[3];
        ns[i * 4 + 2] = c[0] ^ c[1] ^ gmul(c[2], 2) ^ gmul(c[3], 3);
        ns[i * 4 + 3] = gmul(c[0], 3) ^ c[1] ^ c[2] ^ gmul(c[3], 2);
      }
      return ns;
    };

    const INV_SBOX_AES = new Array(256);
    for(let i=0; i<256; i++) INV_SBOX_AES[SBOX_AES[i]] = i;
    const invSubBytes = (s) => s.map(b => INV_SBOX_AES[b]);
    const invShiftRows = (s) => [s[0], s[13], s[10], s[7], s[4], s[1], s[14], s[11], s[8], s[5], s[2], s[15], s[12], s[9], s[6], s[3]];
    const invMixColumns = (s) => {
      let ns = new Array(16);
      for (let i = 0; i < 4; i++) {
        let c = s.slice(i * 4, i * 4 + 4);
        ns[i * 4 + 0] = gmul(c[0], 14) ^ gmul(c[1], 11) ^ gmul(c[2], 13) ^ gmul(c[3], 9);
        ns[i * 4 + 1] = gmul(c[0], 9) ^ gmul(c[1], 14) ^ gmul(c[2], 11) ^ gmul(c[3], 13);
        ns[i * 4 + 2] = gmul(c[0], 13) ^ gmul(c[1], 9) ^ gmul(c[2], 14) ^ gmul(c[3], 11);
        ns[i * 4 + 3] = gmul(c[0], 11) ^ gmul(c[1], 13) ^ gmul(c[2], 9) ^ gmul(c[3], 14);
      }
      return ns;
    };

    try {
      let state = hexToArr(hexM);
      let key = hexToArr(hexK);
      let w = new Array(176);
      for (let i = 0; i < 16; i++) w[i] = key[i];
      for (let i = 4; i < 44; i++) {
        let temp = w.slice((i - 1) * 4, i * 4);
        if (i % 4 === 0) {
          temp = [SBOX_AES[temp[1]] ^ AES_RCON[i / 4], SBOX_AES[temp[2]], SBOX_AES[temp[3]], SBOX_AES[temp[0]]];
        }
        for (let j = 0; j < 4; j++) w[i * 4 + j] = w[(i - 4) * 4 + j] ^ temp[j];
      }

      if (isEncrypt) {
        state = state.map((b, i) => b ^ w[i]);
        for (let r = 1; r < 10; r++) {
          state = mixColumns(shiftRows(subBytes(state))).map((b, i) => b ^ w[r * 16 + i]);
        }
        state = shiftRows(subBytes(state)).map((b, i) => b ^ w[160 + i]);
      } else {
        state = state.map((b, i) => b ^ w[160 + i]);
        for (let r = 9; r >= 1; r--) {
          state = invShiftRows(state);
          state = invSubBytes(state);
          state = state.map((b, i) => b ^ w[r * 16 + i]);
          state = invMixColumns(state);
        }
        state = invShiftRows(state);
        state = invSubBytes(state);
        state = state.map((b, i) => b ^ w[i]);
      }
      return state.map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
    } catch { return "Hex không hợp lệ (Cần đúng 16 byte = 32 ký tự hex)"; }
  };

  const runDES = (hexM, hexK, isEncrypt) => {
    try {
      const hexToBits = h => h.replace(/\s/g, '').split('').map(c => parseInt(c, 16).toString(2).padStart(4, '0')).join('');
      const bitsToHex = b => b.match(/.{4}/g).map(s => parseInt(s, 2).toString(16)).join('').toUpperCase();
      const permute = (bits, table) => table.map(i => bits[i - 1]).join('');

      let m = hexToBits(hexM);
      let k = hexToBits(hexK);
      if(m.length !== 64 || k.length !== 64) return "Cần Hex độ dài 16 ký tự (64 bit)";
      let kn = [];
      let pc1 = permute(k, DES_TABLES.PC1);
      let c = pc1.substr(0, 28), d = pc1.substr(28, 28);
      for (let i = 0; i < 16; i++) {
        let s = DES_TABLES.SHIFTS[i];
        c = c.substr(s) + c.substr(0, s);
        d = d.substr(s) + d.substr(0, s);
        kn.push(permute(c + d, DES_TABLES.PC2));
      }

      let ip = permute(m, DES_TABLES.IP);
      let l = ip.substr(0, 32), r = ip.substr(32, 32);
      for (let i = 0; i < 16; i++) {
        let oldL = l; l = r;
        let e = permute(r, DES_TABLES.E);
        let actualKn = isEncrypt ? kn[i] : kn[15 - i];
        let xor = e.split('').map((b, j) => b ^ actualKn[j]).join('');
        let sboxOut = "";
        for (let j = 0; j < 8; j++) {
          let chunk = xor.substr(j * 6, 6);
          let row = parseInt(chunk[0] + chunk[5], 2), col = parseInt(chunk.substr(1, 4), 2);
          sboxOut += DES_TABLES.S[j][row][col].toString(2).padStart(4, '0');
        }
        r = permute(sboxOut, DES_TABLES.P).split('').map((b, j) => b ^ oldL[j]).join('');
      }
      return bitsToHex(permute(r + l, DES_TABLES.FP));
    } catch { return "Lỗi hex đầu vào"; }
  };

  const runVigenere = (text, keyStr, isEncrypt) => {
    const key = (keyStr || "").toUpperCase();
    const result = [];
    let keyIdx = 0;
    for (let char of text) {
      if (/[a-z]/i.test(char)) {
        const base = char.toUpperCase().charCodeAt(0) - 65;
        const shift = key[keyIdx % key.length].charCodeAt(0) - 65;
        const encrypted = (base + (isEncrypt ? shift : 26 - shift)) % 26;
        result.push(String.fromCharCode(encrypted + (char === char.toUpperCase() ? 65 : 97)));
        keyIdx++;
      } else {
        result.push(char);
      }
    }
    return result.join('');
  };

  const runPlayfair = (text, keyStr, isEncrypt) => {
    const key = (keyStr || "").toUpperCase().replace(/J/g, 'I');
    const alpha = "ABCDEFGHIKLMNOPQRSTUVWXYZ"; 
    let table = [];
    let used = new Set();
    for (let c of key + alpha) {
      if (!used.has(c) && /[A-Z]/.test(c) && c !== 'J') {
        table.push(c);
        used.add(c);
      }
    }
    
    const findPos = (char) => {
      let idx = table.indexOf(char);
      return [Math.floor(idx / 5), idx % 5];
    };

    const clean = text.toUpperCase().replace(/J/g, 'I').replace(/[^A-Z]/g, '');
    let pairs = [];
    
    if (isEncrypt) {
      // Create pairs, inserting 'X' between identical letters in the same pair
      let temp = "";
      for (let i = 0; i < clean.length; i++) {
        if (temp.length % 2 !== 0 && clean[i] === temp[temp.length - 1]) {
           temp += (clean[i] === 'X' ? 'Q' : 'X');
        }
        temp += clean[i];
      }
      if (temp.length % 2 !== 0) {
        temp += 'X';
      }
      for (let i = 0; i < temp.length; i += 2) {
        pairs.push([temp[i], temp[i + 1]]);
      }
    } else {
      // Decrypt mode: assume text is already correctly paired
      for (let i = 0; i < clean.length; i += 2) {
        if (i + 1 < clean.length) {
          pairs.push([clean[i], clean[i + 1]]);
        } else {
          // Just in case ciphertext is malformed (odd length)
          pairs.push([clean[i], 'X']);
        }
      }
    }

    let result = '';
    for (let [c1, c2] of pairs) {
      let pos1 = findPos(c1);
      let pos2 = findPos(c2);
      
      // Safety check if either character is invalid
      if (pos1[0] === undefined || pos2[0] === undefined) continue;

      let r1 = pos1[0], c1_ = pos1[1];
      let r2 = pos2[0], c2_ = pos2[1];

      if (r1 === r2) {
        c1_ = (c1_ + (isEncrypt ? 1 : 4)) % 5;
        c2_ = (c2_ + (isEncrypt ? 1 : 4)) % 5;
      } else if (c1_ === c2_) {
        r1 = (r1 + (isEncrypt ? 1 : 4)) % 5;
        r2 = (r2 + (isEncrypt ? 1 : 4)) % 5;
      } else {
        let tmp = c1_; c1_ = c2_; c2_ = tmp;
      }
      result += table[r1 * 5 + c1_] + table[r2 * 5 + c2_];
    }
    
    return result;
  };

  const runElGamal = (p, g, x, k, m, c1, c2, isEncrypt) => {
    try {
      const pp = BigInt(p);
      let details = `[ BÀI TOÁN ]\nHệ mã ElGamal trên trường sinh tử module p=${pp.toString()}\n\n[ CÁC BƯỚC GIẢI CHI TIẾT ]\n`;
      if (isEncrypt) {
        const gg = BigInt(g), xx = BigInt(x), kk = BigInt(k), mm = BigInt(m);
        details += `Bước 1: Tính khóa công khai (Public key)\n- y = g^x mod p = ${gg.toString()}^${xx.toString()} mod ${pp.toString()}\n`;
        const y = power(gg, xx, pp);
        details += `► Khóa công khai y = ${y.toString()}\n\n`;

        details += `Bước 2: Tính toán mã hóa thông điệp M = ${mm.toString()} với k = ${kk.toString()}\n`;
        const C1 = power(gg, kk, pp);
        details += `► Bán mã C1:\n  - C1 = g^k mod p = ${C1.toString()}\n`;
        const S = power(y, kk, pp);
        details += `► Mật mã chia sẻ (S):\n  - S = y^k mod p = ${S.toString()}\n`;
        const C2 = (mm * S) % pp;
        details += `► Bán mã C2:\n  - C2 = (M × S) mod p = ${mm.toString()} × ${S.toString()} mod ${pp.toString()} = ${C2.toString()}\n`;
        
        details += `\n[ KẾT LUẬN ]\n✔ C1 = ${C1.toString()} | C2 = ${C2.toString()}`;
        return { result: `Khóa công khai y = ${y.toString()}\nC1 = ${C1.toString()} | C2 = ${C2.toString()}`, details };
      } else {
        const xx = BigInt(x), C1 = BigInt(c1), C2 = BigInt(c2);
        details += `Bước 1: Khôi phục khóa chia sẻ (S)\n- S = C1^x mod p = ${C1.toString()}^${xx.toString()} mod ${pp.toString()}\n`;
        const S = power(C1, xx, pp);
        details += `► S = ${S.toString()}\n\n`;
        
        details += `Bước 2: Khôi phục thông điệp gốc M\n`;
        const SInv = getModInverse(S, pp);
        details += `► Tính nghịch đảo mod p của S:\n  - S^-1 mod p = ${SInv.toString()}\n`;
        const M = (C2 * SInv) % pp;
        details += `► Tính M:\n  - M = C2 × S^-1 mod p = ${C2.toString()} × ${SInv.toString()} mod ${pp.toString()} = ${M.toString()}\n`;
        
        details += `\n[ KẾT LUẬN ]\n✔ Thông điệp M = ${M.toString()}`;
        return { result: `Thông điệp gốc M = ${M.toString()}`, details };
      }
    } catch { return { result: "Lỗi hệ ElGamal", details: "" }; }
  };

  const runRailFence = (text, depthStr, isEncrypt) => {
    const depth = parseInt(depthStr);
    if (!depth || depth < 2) return "Bậc (depth) phải >= 2";
    const clean = text.replace(/\s+/g, '');
    if (isEncrypt) {
      let fence = Array.from({length: depth}, () => []);
      let r = 0, dir = 1;
      for (let c of clean) {
        fence[r].push(c);
        r += dir;
        if (r === 0 || r === depth - 1) dir = -dir;
      }
      return fence.map(row => row.join('')).join('');
    } else {
      let len = clean.length;
      let fence = Array.from({length: depth}, () => new Array(len).fill(null));
      let r = 0, dir = 1;
      for (let i = 0; i < len; i++) {
        fence[r][i] = '*';
        r += dir;
        if (r === 0 || r === depth - 1) dir = -dir;
      }
      let idx = 0;
      for (let i = 0; i < depth; i++) {
        for (let j = 0; j < len; j++) {
          if (fence[i][j] === '*' && idx < len) fence[i][j] = clean[idx++];
        }
      }
      let res = '', curr_r = 0, curr_dir = 1;
      for (let i = 0; i < len; i++) {
        res += fence[curr_r][i];
        curr_r += curr_dir;
        if (curr_r === 0 || curr_r === depth - 1) curr_dir = -curr_dir;
      }
      return res;
    }
  };

  const runVigenereAuto = (text, keyStr, isEncrypt) => {
    let key = (keyStr || "").toUpperCase().replace(/[^A-Z]/g, '');
    let clean = text.toUpperCase().replace(/[^A-Z]/g, '');
    let res = "";
    if (isEncrypt) {
      for (let i = 0; i < clean.length; i++) {
        let kCharCode = i < key.length ? key.charCodeAt(i) : clean.charCodeAt(i - key.length);
        let shift = kCharCode - 65;
        let c = String.fromCharCode(((clean.charCodeAt(i) - 65 + shift) % 26) + 65);
        res += c;
      }
    } else {
      for (let i = 0; i < clean.length; i++) {
        let kCharCode = i < key.length ? key.charCodeAt(i) : res.charCodeAt(i - key.length);
        let shift = kCharCode - 65;
        let p = String.fromCharCode(((clean.charCodeAt(i) - 65 - shift + 26) % 26) + 65);
        res += p;
      }
    }
    return res;
  };

  const runMonoalphabetic = (text, keyStr, isEncrypt) => {
    let alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let key = (keyStr || "").toUpperCase().padEnd(26, 'A').substring(0, 26);
    let res = "";
    for (let char of text.toUpperCase()) {
      if (/[A-Z]/.test(char)) {
        if (isEncrypt) {
          res += key[alpha.indexOf(char)];
        } else {
          res += alpha[key.indexOf(char)] || char;
        }
      } else {
        res += char;
      }
    }
    return res;
  };

  const runCRTSystem = (aStr, nStr) => {
    try {
      let aArr = (aStr || "").split(',').map(s => BigInt(s.trim()));
      let nArr = (nStr || "").split(',').map(s => BigInt(s.trim()));
      if (aArr.length !== nArr.length || aArr.length === 0) return { result: "Lỗi", details: "Mảng a và m phải cùng kích thước." };
      let details = `[ BÀI TOÁN ]\nGiải hệ phương trình đồng dư CRT:\n`;
      for(let i=0; i<aArr.length; i++) details += `x ≡ ${aArr[i].toString()} (mod ${nArr[i].toString()})\n`;
      details += `\n[ CÁC BƯỚC GIẢI CHI TIẾT ]\n`;
      
      let M = BigInt(1);
      for (let ni of nArr) M *= ni;
      details += `M = ${nArr.map(n => n.toString()).join(" × ")} = ${M.toString()}\n\n`;
      
      let sumExp = [];
      let result = BigInt(0);
      details += `Tính các hệ số:\n`;
      for (let i = 0; i < nArr.length; i++) {
        let Mi = M / nArr[i];
        let yi = getModInverse(Mi, nArr[i]);
        if (yi === null) return { result: "Lỗi", details: "Các modulo không phải bộ nguyên tố cùng nhau." };
        details += `► M_${i+1} = ${M.toString()}/${nArr[i].toString()} = ${Mi.toString()}\n`;
        details += `► y_${i+1} = ${Mi.toString()}^(-1) mod ${nArr[i].toString()} = ${yi.toString()}\n`;
        let term = aArr[i] * Mi * yi;
        details += `► a_${i+1} × M_${i+1} × y_${i+1} = ${aArr[i].toString()} × ${Mi.toString()} × ${yi.toString()} = ${term.toString()}\n\n`;
        result += term;
        sumExp.push(`${aArr[i].toString()}×M_${i+1}×y_${i+1}`);
      }
      
      let finalX = result % M;
      details += `Kết hợp:\n► x = (${sumExp.join(" + ")}) mod ${M.toString()}\n► Tổng bên trong = ${result.toString()}\n► x = ${finalX.toString()}\n\n`;

      details += `Xác minh:\n`;
      let isValid = true;
      for (let i = 0; i < nArr.length; i++) {
         let check = finalX % nArr[i];
         let mark = check === aArr[i] ? '✔' : '✘';
         if (!mark) isValid = false;
         details += `► ${finalX.toString()} mod ${nArr[i].toString()} = ${check.toString()} ${mark} (expected ${aArr[i].toString()})\n`;
      }
      
      return { result: `X ≡ ${finalX.toString()} (mod ${M.toString()})`, details: details + `\n[ KẾT LUẬN ]\n✔ Nghiệm hệ PT X = ${finalX.toString()}` };
    } catch { return { result: "Lỗi định dạng", details: "" }; }
  };

  const runCRTPow = (base, exp, p, q) => {
    try {
      let pp = BigInt(p), qq = BigInt(q), bb = BigInt(base), ee = BigInt(exp);
      let details = `[ BÀI TOÁN ]\nTính nhanh lũy thừa modulo sử dụng Định lý Số Dư Trung Hoa:\nX = ${bb.toString()}^${ee.toString()} mod (${pp.toString()} × ${qq.toString()})\n\n[ CÁC BƯỚC GIẢI CHI TIẾT ]\n`;
      let N = pp * qq;
      details += `Bước 1: Hệ phương trình tương đương\n- m1 = X mod ${p.toString()}\n- m2 = X mod ${q.toString()}\n\n`;
      
      let exp1 = ee % (pp - BigInt(1));
      let exp2 = ee % (qq - BigInt(1));
      details += `Bước 2: Rút gọn số mũ bằng định lý Fermat (a^phi(n) = 1)\n- exp1 = ${ee.toString()} mod (${p.toString()} - 1) = ${exp1.toString()}\n- exp2 = ${ee.toString()} mod (${q.toString()} - 1) = ${exp2.toString()}\n\n`;
      
      let m1 = power(bb % pp, exp1, pp);
      let m2 = power(bb % qq, exp2, qq);
      details += `Bước 3: Tính các phần dư cơ bản\n- m1 = ${bb.toString()}^${exp1.toString()} mod ${p.toString()} = ${m1.toString()}\n- m2 = ${bb.toString()}^${exp2.toString()} mod ${q.toString()} = ${m2.toString()}\n\n`;
      
      details += `Bước 4: Giải hệ CRT để tìm nghiệm cuối\n► p = ${p.toString()}, q = ${q.toString()}\n`;
      let Ni1 = qq, Ni2 = pp;
      let Inv1 = getModInverse(Ni1, pp), Inv2 = getModInverse(Ni2, qq);
      details += `  - N1 = q = ${Ni1.toString()}, Nghịch đảo N1 mod p = ${Inv1.toString()}\n`;
      details += `  - N2 = p = ${Ni2.toString()}, Nghịch đảo N2 mod q = ${Inv2.toString()}\n`;
      
      let res = (m1 * Ni1 * Inv1 + m2 * Ni2 * Inv2) % N;
      details += `\n► X = (m1 * N1 * Inv1 + m2 * N2 * Inv2) mod N\n► X = ${res.toString()}\n`;
      return { result: `${res.toString()}`, details: details + `\n[ KẾT LUẬN ]\n✔ ${bb.toString()}^${ee.toString()} mod ${N.toString()} = ${res.toString()}` };
    } catch { return { result: "Lỗi thông số nguyên tố p,q CRT", details: "" }; }
  };

  const gcd = (a, b) => b === BigInt(0) ? a : gcd(b, a % b);

  const runPrimitiveRoot = (g, n) => {
    try {
      let gg = BigInt(g), nn = BigInt(n);
      if (nn <= BigInt(2)) return "n > 2";
      let details = `[ BÀI TOÁN ]\nKiểm tra xem ${gg.toString()} có là căn nguyên thủy của ${nn.toString()} không\n\n[ CÁC BƯỚC GIẢI CHI TIẾT ]\n`;
      
      let gcdVal = gcd(gg, nn);
      details += `Bước 1: Kiểm tra gcd(${gg.toString()}, ${nn.toString()}) = ${gcdVal.toString()}\n`;
      if (gcdVal !== BigInt(1)) {
          return { result: `✘ Không là Căn nguyên thủy`, details: details + `\n[ KẾT LUẬN ]\n✘ ${gg.toString()} không nguyên tố cùng nhau với ${nn.toString()}`};
      }

      let phi = nn - BigInt(1);
      details += `Bước 2: Tính φ(${nn.toString()}) = ${phi.toString()} (Hệ thống giả định Modulo là Số Nguyên Tố)\n`;
      
      let factors = [];
      let temp = phi;
      for (let i = BigInt(2); i * i <= temp; i++) {
        if (temp % i === BigInt(0)) {
          factors.push(i);
          while (temp % i === BigInt(0)) temp /= i;
        }
      }
      if (temp > BigInt(1)) factors.push(temp);
      
      details += `Bước 3: Phân tích các ước nguyên tố của φ(${nn.toString()}) = ${phi.toString()}\n- Các ước nguyên tố p: ${factors.map(f=>f.toString()).join(', ')}\n\n`;
      
      details += `Bước 4: Kiểm tra điều kiện căn nguyên thủy\n- Lý thuyết: ${gg.toString()} là căn ng.thủy nếu ${gg.toString()}^(φ/p) ≢ 1 (mod ${nn.toString()}) cho tất cả ước p\n`;
      
      let isPrimitive = true;
      for (let f of factors) {
        let exp = phi / f;
        let p_res = power(gg, exp, nn);
        if (p_res === BigInt(1)) {
          details += `► Xét p = ${f.toString()}: ${gg.toString()}^${exp.toString()} mod ${nn.toString()} = 1 [✘ VPH]\n`;
          isPrimitive = false;
          break;
        } else {
          details += `► Xét p = ${f.toString()}: ${gg.toString()}^${exp.toString()} mod ${nn.toString()} = ${p_res.toString()} [✔]\n`;
        }
      }
      let finalRes = isPrimitive ? `✔ ${gg.toString()} LÀ căn nguyên thủy của ${nn.toString()}` : `✘ ${gg.toString()} KHÔNG là căn nguyên thủy`;
      return { result: finalRes, details: details + `\n[ KẾT LUẬN ]\n` + finalRes };
    } catch { return "Lỗi dữ liệu đầu vào. Cần nhập số nguyên hợp lệ."; }
  };

  const runModPow = (a, b, m) => {
    try {
      let rs = BigInt(1), aa = BigInt(a) % BigInt(m), bb = BigInt(b), mm = BigInt(m);
      let details = `[ BÀI TOÁN ]\nTính ${aa.toString()}^${bb.toString()} mod ${mm.toString()}\n\n[ THUẬT TOÁN BÌNH PHƯƠNG NHÂN LIÊN TIẾP ]\n`;
      details += `Hệ nhị phân của số mũ ${bb.toString()} là: ${bb.toString(2)}\n\n`;
      let stepCounter = 1;
      while (bb > BigInt(0)) {
        details += `► Bước ${stepCounter}:\n`;
        if (bb % BigInt(2) === BigInt(1)) {
          rs = (rs * aa) % mm;
          details += `- Bit 1 ➜ R = (R * A) mod M = ${rs.toString()}\n`;
        } else {
          details += `- Bit 0 ➜ R không đổi = ${rs.toString()}\n`;
        }
        bb /= BigInt(2);
        if (bb > BigInt(0)) {
          aa = (aa * aa) % mm;
          details += `- Cập nhật A = A^2 mod M = ${aa.toString()}\n\n`;
        }
        stepCounter++;
      }
      details += `\n[ KẾT LUẬN ]\n✔ Kết quả = ${rs.toString()}`;
      return { result: rs.toString(), details };
    } catch { return "Lỗi đầu vào"; }
  };

  const runModInv = (a, m) => {
    try {
      let aa = BigInt(a), mm = BigInt(m);
      if (mm === BigInt(1)) return { result: "0", details: "Nghịch đảo là 0" };
      let details = `[ BÀI TOÁN ]\nTìm nghịch đảo modulus của ${aa.toString()} mod ${mm.toString()}\n\n[ ALGORITHM TABLE ]\n`;
      details += `| Q | A2 | A1 | A3 | B2 | B1 | B3 |\n`;
      details += `|---|---|---|---|---|---|---|\n`;
      
      details += `| 0 | 0 | 1 | ${aa.toString()} | 1 | 0 | ${mm.toString()} |\n`;
      let A2 = BigInt(1), A1 = BigInt(0), A3 = mm;
      let B2 = BigInt(0), B1 = BigInt(1), B3 = aa;
      details += `| 0 | ${A2.toString()} | ${A1.toString()} | ${A3.toString()} | ${B2.toString()} | ${B1.toString()} | ${B3.toString()} |\n`;
      
      while (B3 > BigInt(0)) {
        let Q = A3 / B3;
        let nextA2 = B2, nextA1 = B1, nextA3 = B3;
        let nextB2 = A2 - Q * B2;
        let nextB1 = A1 - Q * B1;
        let nextB3 = A3 - Q * B3;
        
        details += `| ${Q.toString()} | ${nextA2.toString()} | ${nextA1.toString()} | ${nextA3.toString()} | ${nextB2.toString()} | ${nextB1.toString()} | ${nextB3.toString()} |\n`;
        
        A2 = nextA2; A1 = nextA1; A3 = nextA3;
        B2 = nextB2; B1 = nextB1; B3 = nextB3;
      }
      
      if (A3 !== BigInt(1)) {
        details += `\n[ PHÂN TÍCH BẢNG SAU KHI DỪNG ]\n► B3 = 0 nên thuật toán dừng lại.\n► Tại dòng cuối cùng có A3 = ${A3.toString()}.\n► Suy ra Ước chung lớn nhất GCD(a, n) = ${A3.toString()}.\n`;
        details += `\n[ KẾT LUẬN ]\n✘ Không tồn tại nghịch đảo vì GCD(a, n) ≠ 1`;
        return { result: "Không tồn tại", details };
      }
      
      let inv = A1;
      details += `\n[ PHÂN TÍCH BẢNG & TRÍCH XUẤT ĐÁP ÁN ]\n`;
      details += `Bước 1: Đánh giá quá trình dừng thuật toán\n► Vòng lặp dừng khi cột B3 đạt giá trị 0.\n► Lúc này toàn bộ đáp án hội tụ trên hàng mang dấu mốc kết thúc (hàng chữ cái A).\n► Cột A3 lưu giá trị Ước chung lớn nhất. Ta có A3 = 1 ➜ GCD = 1 [✔ Thỏa mãn có nghịch đảo]\n\n`;
      details += `Bước 2: Trích xuất Nghịch Đảo từ Bảng\n► Định lý: Nghịch đảo của tham số \`a\` nằm tại ô giao cắt của cột A1.\n► Tra bảng: Giá trị tại A1 là ${inv.toString()}\n`;
      
      if (inv < BigInt(0)) {
        inv += mm;
        details += `\nBước 3: Hiệu chỉnh Modulo Bù\n► Vì A1 mang dấu âm (${A1.toString()}), tiến hành cộng thêm Modulo ${mm.toString()} để được số dư dương chuẩn xác.\n► Đáp số = ${A1.toString()} + ${mm.toString()} = ${inv.toString()}\n`;
      } else {
        details += `\nBước 3: Hiệu chỉnh Modulo Bù\n► Vì A1 mang dấu dương (${A1.toString()}), ta lấy thẳng luôn giá trị đó không cần hiệu chỉnh.\n► Đáp số = ${inv.toString()}\n`;
      }

      details += `\n[ KẾT LUẬN ]\n✔ Nghịch đảo của thuật toán là ${inv.toString()}`;
      return { result: inv.toString(), details };
    } catch { return { result:"Lỗi tính toán", details:"" }; }
  };

  const runEuler = (n) => {
    try {
      let nn = BigInt(n);
      let res = nn;
      let details = `[ BÀI TOÁN ]\nTính hàm Euler φ(${nn.toString()})\n\n[ PHÂN TÍCH THỪA SỐ NGUYÊN TỐ ]\n`;
      let temp = nn;
      for (let p = BigInt(2); p * p <= temp; p += BigInt(1)) {
        if (temp % p === BigInt(0)) {
          details += `► Phát hiện nhân tử nguyên tố p = ${p.toString()}\n`;
          while (temp % p === BigInt(0)) temp /= p;
          res -= res / p;
          details += `- Cập nhật phi = phi * (1 - 1/${p.toString()}) = ${res.toString()}\n\n`;
        }
      }
      if (temp > BigInt(1)) {
        details += `► Phát hiện nhân tử nguyên tố p = ${temp.toString()}\n`;
        res -= res / temp;
        details += `- Cập nhật phi = phi * (1 - 1/${temp.toString()}) = ${res.toString()}\n\n`;
      }
      details += `[ KẾT LUẬN ]\n✔ φ(${nn.toString()}) = ${res.toString()}`;
      return { result: res.toString(), details };
    } catch { return "Lỗi dữ liệu"; }
  };

  const runDiscreteLog = (g, y, p) => {
    try {
      let gg = BigInt(g), yy = BigInt(y), pp = BigInt(p);
      let n = BigInt(Math.ceil(Math.sqrt(Number(pp))));
      
      let details = `[ BÀI TOÁN ]\nTìm x sao cho ${gg.toString()}^x ≡ ${yy.toString()} (mod ${pp.toString()})\n\n[ THUẬT TOÁN BABY-STEP GIANT-STEP ]\n`;
      details += `Bước 1: Tính giới hạn m = ⌈√p⌉\n- m = ⌈√${pp.toString()}⌉ = ${n.toString()}\n\n`;
      
      let valueMap = new Map();
      let val = BigInt(1);
      details += `Bước 2: Baby-steps (Tạo bảng tra cứu g^j mod p)\n► Lưu trữ tối đa ${n.toString()} giá trị:\n`;
      for (let j = BigInt(0); j < n; j++) {
        valueMap.set(val.toString(), j);
        if (j < BigInt(5)) {
            details += `  - j = ${j.toString()} ➜ ${gg.toString()}^${j.toString()} mod ${pp.toString()} = ${val.toString()}\n`;
        } else if (j === BigInt(5)) {
            details += `  - ... (Lược bớt các bước trung gian)\n`;
        }
        val = (val * gg) % pp;
      }
      
      details += `\nBước 3: Giant-steps (Tìm kiếm)\n► Factor = g^-m mod p\n`;
      let factor = power(gg, pp - BigInt(1) - n, pp);
      details += `  - Tính g^-${n.toString()} = ${factor.toString()}\n\n`;
      
      val = yy;
      details += `► Duyệt kiểm tra y × (g^-m)^i :\n`;
      for (let i = BigInt(0); i < n; i++) {
        if (valueMap.has(val.toString())) {
          let j = valueMap.get(val.toString());
          let x = i * n + j;
          details += `  - i = ${i.toString()} ➜ Giá trị = ${val.toString()}. [✔ TÌM THẤY TRONG BẢNG tại j = ${j.toString()}]\n`;
          details += `\n[ KẾT LUẬN ]\n✔ Nghiệm x = i × m + j = ${i.toString()} × ${n.toString()} + ${j.toString()} = ${x.toString()}`;
          return { result: `x = ${x.toString()}`, details };
        } else {
            if (i < BigInt(5)) details += `  - i = ${i.toString()} ➜ Giá trị = ${val.toString()} [✘]\n`;
            else if (i === BigInt(5)) details += `  - ... (Tiếp tục dò tìm)\n`;
        }
        val = (val * factor) % pp;
      }
      return { result: "Không tìm thấy x", details: details + "\n[ KẾT LUẬN ]\n✘ Vô nghiệm." };
    } catch { return { result: "Ngoại lệ", details: "Lỗi thực thi BSGS" }; }
  };

  const runModExpr = (expr, modStr) => {
    try {
      let mod = BigInt(modStr);
      let e = expr.replace(/[0-9]+/g, (m) => `BigInt(${m})`);
      let result = eval(e);
      let resMod = result % mod;
      return resMod < BigInt(0) ? (resMod + mod).toString() : resMod.toString();
    } catch (err) {
      return "Biểu thức không hợp lệ. Phép toán: +, -, *, /, **";
    }
  };

  const runDSA = (p, q, h, x, k, m, y_pub, r_sig, s_sig, isEncrypt) => {
    try {
      let pp = BigInt(p), qq = BigInt(q), hh = BigInt(h), mm = BigInt(m);
      let exp = (pp - BigInt(1)) / qq;
      let gg = power(hh, exp, pp);
      
      let details = `[ BÀI TOÁN ]\nHệ thống Chữ ký số điện tử DSA\n\n[ CÁC BƯỚC GIẢI CHI TIẾT ]\n`;
      details += `Bước 1: Tính toán khóa chung g\n► g = h^((p-1)/q) mod p = ${hh.toString()}^${exp.toString()} mod ${pp.toString()} = ${gg.toString()}\n\n`;
      
      if (isEncrypt) {
        let xx = BigInt(x), kk = BigInt(k);
        let y = power(gg, xx, pp);
        details += `Bước 2: Tạo chữ ký số (Sinh r, s)\n► Y = g^x mod p = ${y.toString()}\n`;
        let g_k = power(gg, kk, pp);
        let r = g_k % qq;
        details += `► Tính r:\n  - g^k mod p = ${gg.toString()}^${kk.toString()} mod ${pp.toString()} = ${g_k.toString()}\n  - r = (g^k mod p) mod q = ${r.toString()}\n`;
        let kInv = getModInverse(kk, qq);
        let s = (kInv * (mm + xx * r)) % qq;
        if (s < BigInt(0)) s += qq;
        details += `► Tính s:\n  - s = k^-1 × (M + x×r) mod q = ${s.toString()}\n\n`;
        
        let w = getModInverse(s, qq);
        let u1 = (mm * w) % qq;
        let u2 = (r * w) % qq;
        let v = ((power(gg, u1, pp) * power(y, u2, pp)) % pp) % qq;
        let isValid = v === r;

        details += `[ BƯỚC VERIFY TRUNG GIAN ]\n► w = s^-1 mod q = ${w.toString()}\n► u1 = (${mm.toString()} × ${w.toString()}) mod q = ${u1.toString()}\n► u2 = (${r.toString()} × ${w.toString()}) mod q = ${u2.toString()}\n► v = (g^u1 × y^u2 mod p) mod q = ${v.toString()}\n\n`;
        details += `[ KẾT LUẬN ]\n${isValid ? '✔ VALID' : '✘ INVALID'} (v = r = ${v.toString()})`;
        
        let result = `► PUBLIC KEY (Y): ${y.toString()}\n► SIGNATURE (r, s): ${r.toString()}, ${s.toString()}`;
        return { result, details };
      } else {
        let yy = BigInt(y_pub), rr = BigInt(r_sig), ss = BigInt(s_sig);
        details += `Bước 2: Quá trình Xác thực nội bộ (Verification)\n`;
        if (rr <= BigInt(0) || rr >= qq || ss <= BigInt(0) || ss >= qq) return { result: "Lỗi phạm vi r, s", details: details + "\n[ KẾT LUẬN ]\n✘ Chữ ký ngoài phạm vi" };
        let w = getModInverse(ss, qq);
        details += `► Tính w = s^-1 mod q = ${w.toString()}\n`;
        let u1 = (mm * w) % qq;
        details += `► Tính u1 = (M × w) mod q = ${u1.toString()}\n`;
        let u2 = (rr * w) % qq;
        details += `► Tính u2 = (r × w) mod q = ${u2.toString()}\n`;
        let v = ((power(gg, u1, pp) * power(yy, u2, pp)) % pp) % qq;
        details += `► Tính v = (g^u1 × Y^u2 mod p) mod q = ${v.toString()}\n\n`;
        let isValid = v === rr;
        details += `[ KẾT LUẬN ]\nĐối chiếu v (${v.toString()}) và r (${rr.toString()}): ${isValid ? '✔ KHỚP (VALID)' : '✘ KHÔNG KHỚP (INVALID)'}`;
        return { result: isValid ? "✔ CHỮ KÝ HỢP LỆ (VALID)" : "✘ CHỮ KÝ BỊ TỪ CHỐI (INVALID)", details };
      }
    } catch { return { result:"Lỗi DSA", details:""}; }
  };

  const handleCalculate = () => {
    setError(''); setOutput(''); setDetails('');
    try {
      const fd = formData;
      let res = "";
      switch (algo) {
        case 'aes': res = runAES(fd.hex_m || "", fd.hex_k || "", mode === 'encrypt'); break;
        case 'des': res = runDES(fd.hex_m || "", fd.hex_k || "", mode === 'encrypt'); break;
        case 'mod_pow': res = runModPow(fd.a_base, fd.m_exp, fd.n_mod); break;
        case 'mod_inv': res = runModInv(fd.a_base, fd.n_mod); break;
        case 'euler': res = runEuler(fd.n_mod); break;
        case 'rsa':
          const nVal = BigInt(fd.p_val) * BigInt(fd.q_val);
          let rd = `[ BÀI TOÁN ]\nThuật toán RSA\n\n[ CÁC BƯỚC GIẢI CHI TIẾT ]\n`;
          rd += `Bước 1: Cơ sở Modulus\n- p = ${fd.p_val}, q = ${fd.q_val}\n- n = p × q = ${nVal.toString()}\n\n`;
          if (mode === 'encrypt') {
            const C = power(fd.m_number, fd.e_val, nVal);
            rd += `Bước 2: Quá trình Mã hóa (Encryption)\n► Bản rõ M = ${fd.m_number}\n► Tính Bản mã C = M^e mod n = ${fd.m_number}^${fd.e_val} mod ${nVal.toString()}\n\n`;
            rd += `[ KẾT LUẬN ]\n✔ C = ${C.toString()}`;
            res = { result: C.toString(), details: rd };
          } else {
            const phiN = (BigInt(fd.p_val) - BigInt(1)) * (BigInt(fd.q_val) - BigInt(1));
            const d = getModInverse(fd.e_val, phiN);
            rd += `Bước 2: Tìm khóa bí mật (d) giải mã\n- φ(n) = (p-1)(q-1) = ${phiN.toString()}\n- e = ${fd.e_val}\n► Tính d = e^-1 mod φ(n) = ${d.toString()}\n\n`;
            const M = power(fd.m_number, d, nVal);
            rd += `Bước 3: Giải mã (Decryption)\n► C = ${fd.m_number}\n► Tính M = C^d mod n = ${fd.m_number}^${d.toString()} mod ${nVal.toString()}\n\n`;
            rd += `[ KẾT LUẬN ]\n✔ M = ${M.toString()}`;
            res = { result: M.toString(), details: rd };
          }
          break;
        case 'caesar':
          const shift = parseInt(fd.key_n) || 0;
          res = (fd.text || "").replace(/[a-z]/gi, (c) => {
            const b = c < 'a' ? 65 : 97;
            const s = mode === 'encrypt' ? shift : 26 - (shift % 26);
            return String.fromCharCode(((c.charCodeAt(0) - b + s) % 26) + b);
          });
          break;
        case 'vigenere':
          res = runVigenere(fd.text || "", fd.key_str || "", mode === 'encrypt');
          break;
        case 'vigenere_auto':
          res = runVigenereAuto(fd.text || "", fd.key_str || "", mode === 'encrypt');
          break;
        case 'playfair':
          res = runPlayfair(fd.text || "", fd.key_str || "", mode === 'encrypt');
          break;
        case 'railfence':
          res = runRailFence(fd.text || "", fd.key_n || "2", mode === 'encrypt');
          break;
        case 'monoalphabetic':
          res = runMonoalphabetic(fd.text || "", fd.key_str || "", mode === 'encrypt');
          break;
        case 'crt_system':
          res = runCRTSystem(fd.a_str || "", fd.n_str || "");
          break;
        case 'crt_pow':
          res = runCRTPow(fd.a_base, fd.m_exp, fd.p_val, fd.q_val);
          break;
        case 'primitive_root':
          res = runPrimitiveRoot(fd.a_base, fd.n_mod);
          break;
        case 'discrete_log':
          res = runDiscreteLog(fd.a_base, fd.b_val, fd.n_mod);
          break;
        case 'mod_expr':
          res = runModExpr(fd.expr_str || "", fd.n_mod);
          break;
        case 'elgamal':
          res = runElGamal(fd.p_val, fd.a_root, fd.x_private, fd.k_random, fd.m_number, fd.c1_val, fd.c2_val, mode === 'encrypt');
          break;
        case 'dsa':
          res = runDSA(fd.p_val, fd.q_val, fd.h_val, fd.x_private, fd.k_random, fd.m_number, fd.y_public, fd.r_val, fd.s_val, mode === 'encrypt');
          break;
        case 'diffie':
          const sharedA = power(fd.a_root, fd.xa_private, fd.p_val);
          const sharedB = power(fd.a_root, fd.xb_private, fd.p_val);
          const sharedSecret = power(sharedB, fd.xa_private, fd.p_val);
          let dl = `[ BÀI TOÁN ]\nTrao đổi khóa Diffie-Hellman\n\n[ CÁC BƯỚC GIẢI CHI TIẾT ]\n`;
          dl += `Bước 1: Hai bên tạo khóa công khai\n`;
          dl += `► Alice (A) chọn xA = ${fd.xa_private}\n  - YA = g^xA mod p = ${fd.a_root}^${fd.xa_private} mod ${fd.p_val} = ${sharedA.toString()}\n`;
          dl += `► Bob (B) chọn xB = ${fd.xb_private}\n  - YB = g^xB mod p = ${fd.a_root}^${fd.xb_private} mod ${fd.p_val} = ${sharedB.toString()}\n\n`;
          dl += `Bước 2: Tính khóa chung K\n`;
          dl += `► Khóa chung do Alice tính:\n  - K = YB^xA mod p = ${sharedB.toString()}^${fd.xa_private} mod ${fd.p_val} = ${sharedSecret.toString()}\n`;
          dl += `► Khóa chung do Bob tính:\n  - K = YA^xB mod p = ${sharedA.toString()}^${fd.xb_private} mod ${fd.p_val} = ${power(sharedA, fd.xb_private, fd.p_val).toString()}\n\n`;
          dl += `[ KẾT LUẬN ]\n✔ Khóa chung tạo thành công K = ${sharedSecret.toString()}`;
          res = { result: `A: ${sharedA.toString()} | B: ${sharedB.toString()} | Secret: ${sharedSecret.toString()}`, details: dl };
          break;
        default: res = "Vui lòng chọn thuật toán.";
      }
      if (typeof res === 'object' && res !== null && res.result !== undefined) {
        setOutput(res.result);
        if (res.details) setDetails(res.details);
      } else {
        setOutput(res);
      }
    } catch (err) { setError("Dữ liệu nhập không hợp lệ hoặc sai định dạng."); }
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-50 via-indigo-50 to-purple-50 font-sans text-slate-900 flex overflow-hidden">
      {/* SIDEBAR DYNAMIC */}
      <aside 
        onMouseEnter={() => setIsSidebarOpen(true)} onMouseLeave={() => setIsSidebarOpen(false)}
        className={`fixed left-0 top-0 h-full bg-slate-950/95 backdrop-blur-3xl text-white z-[60] transition-all duration-300 ease-out shadow-[20px_0_50px_rgba(0,0,0,0.5)] border-r border-white/5 ${isSidebarOpen ? 'w-80' : 'w-20'}`}
      >
        <div className="flex flex-col h-full relative overflow-hidden">
          <div className={`absolute top-0 left-0 w-full h-full pointer-events-none transition-opacity duration-700 ${isSidebarOpen ? 'opacity-100' : 'opacity-0'}`}>
            <div className="absolute top-0 right-0 w-64 h-64 bg-indigo-600/20 rounded-full blur-[80px]"></div>
            <div className="absolute bottom-40 -left-20 w-64 h-64 bg-fuchsia-600/20 rounded-full blur-[80px]"></div>
          </div>
          
          <div className="h-20 flex items-center px-6 border-b border-white/10 shrink-0 bg-white/5 relative z-10 transition-colors hover:bg-white/10">
            <Shield size={28} className="min-w-[28px] text-fuchsia-500 drop-shadow-[0_0_15px_rgba(217,70,239,0.8)]" />
            <span className={`ml-4 font-black text-2xl tracking-tighter bg-gradient-to-r from-indigo-300 via-fuchsia-300 to-pink-300 bg-clip-text text-transparent whitespace-nowrap transition-all duration-300 ${isSidebarOpen ? 'opacity-100 translate-x-0' : 'opacity-0 -translate-x-4 absolute pointer-events-none'}`}>UTC CRYPTO</span>
          </div>

          <div className="flex-1 overflow-y-auto py-8 custom-scrollbar relative z-10 px-3">
            {CHAPTERS.map((chap, cIdx) => (
              <div key={cIdx} className="mb-8">
                <div className={`px-4 mb-4 flex items-center gap-3 transition-all duration-300 ${isSidebarOpen ? 'opacity-100' : 'opacity-0 h-0 overflow-hidden mb-0 m-0'}`}>
                   <div className="w-4 h-[1px] bg-indigo-500/50"></div>
                   <div className="text-[10px] font-black text-indigo-400 uppercase tracking-widest whitespace-nowrap">{chap.title}</div>
                   <div className="flex-1 h-[1px] bg-indigo-500/20"></div>
                </div>
                <nav className="space-y-1.5">
                  {chap.algorithms.map((a) => {
                    const isActive = algo === a.id;
                    return (
                      <button
                        key={a.id} onClick={() => { setAlgo(a.id); setOutput(''); setDetails(''); setFormData({}); }}
                        className={`w-full flex items-center p-3.5 rounded-2xl transition-all duration-300 group relative overflow-hidden ${isActive ? 'bg-gradient-to-r from-indigo-500/20 to-transparent border-l-4 border-indigo-400 shadow-[inset_0_1px_1px_rgba(255,255,255,0.05)]' : 'border-l-4 border-transparent hover:bg-white/5 hover:border-white/20'}`}
                      >
                        {isActive && <div className="absolute inset-0 bg-gradient-to-r from-indigo-500/10 to-transparent opacity-50"></div>}
                        <div className={`min-w-[28px] flex justify-center transition-all duration-300 relative z-10 ${isActive ? 'scale-110' : 'group-hover:scale-110'}`}>
                           {isActive ? <Key size={20} className="text-indigo-400 drop-shadow-[0_0_12px_rgba(129,140,248,1)]" /> : <ChevronRight size={18} className="text-slate-500 group-hover:text-fuchsia-400 transition-colors drop-shadow-sm" />}
                        </div>
                        <span className={`ml-4 text-[13px] whitespace-nowrap transition-all duration-300 relative z-10 ${isSidebarOpen ? 'opacity-100 translate-x-0' : 'opacity-0 -translate-x-4 absolute pointer-events-none'} ${isActive ? 'text-white font-bold tracking-wide' : 'text-slate-400 group-hover:text-white font-medium'}`}>{a.name}</span>
                        {isActive && isSidebarOpen && <div className="absolute right-4 w-1.5 h-1.5 rounded-full bg-indigo-400 shadow-[0_0_8px_rgba(129,140,248,1)] animate-ping"></div>}
                      </button>
                    )
                  })}
                </nav>
              </div>
            ))}
          </div>
        </div>
      </aside>

      <div className={`flex-1 transition-all duration-300 h-screen overflow-y-auto ${isSidebarOpen ? 'ml-80' : 'ml-20'}`}>
        <header className="bg-gradient-to-r from-white via-indigo-50 to-purple-50 border-b border-indigo-200/50 h-16 flex items-center justify-between px-8 sticky top-0 z-40 backdrop-blur-sm">
          <div className="flex items-center gap-3">
             <BookOpen size={24} className="text-indigo-600" />
             <span className="text-sm font-bold text-slate-700 uppercase tracking-tighter">An toàn & Bảo mật thông tin</span>
          </div>
        </header>

        <main className="p-10 max-w-7xl mx-auto">
          <div className="bg-white rounded-3xl shadow-2xl border border-indigo-100/50 p-10 relative overflow-hidden">
            <div className="absolute top-0 right-0 p-8 opacity-5"><Binary size={140} /></div>
            <div className="absolute -top-20 -right-20 w-40 h-40 bg-indigo-200 rounded-full blur-3xl opacity-10"></div>
            <div className="absolute -bottom-20 -left-20 w-40 h-40 bg-purple-200 rounded-full blur-3xl opacity-10"></div>

            <div className="flex justify-between items-center mb-12 relative z-10">
              <h2 className="text-4xl font-black bg-gradient-to-r from-indigo-600 to-purple-600 bg-clip-text text-transparent uppercase tracking-tighter">
                {CHAPTERS.flatMap(c => c.algorithms).find(a => a.id === algo)?.name}
              </h2>
              {['aes', 'des', 'rsa', 'caesar', 'vigenere', 'playfair', 'vigenere_auto', 'railfence', 'monoalphabetic', 'elgamal', 'dsa'].includes(algo) && (
                <div className="flex bg-gradient-to-r from-slate-100 to-indigo-50 p-1.5 rounded-2xl shadow-lg border border-indigo-200/50">
                  <button onClick={() => { setMode('encrypt'); setOutput(''); setDetails(''); }} className={`px-6 py-2 rounded-xl text-xs font-bold transition-all ${mode === 'encrypt' ? 'bg-gradient-to-r from-indigo-600 to-purple-600 shadow-lg text-white' : 'text-slate-500 hover:text-slate-700'}`}>🔒 MÃ HÓA</button>
                  <button onClick={() => { setMode('decrypt'); setOutput(''); setDetails(''); }} className={`px-6 py-2 rounded-xl text-xs font-bold transition-all ${mode === 'decrypt' ? 'bg-gradient-to-r from-indigo-600 to-purple-600 shadow-lg text-white' : 'text-slate-500 hover:text-slate-700'}`}>🔓 GIẢI MÃ</button>
                </div>
              )}
            </div>

            <div className="space-y-8 relative z-10">
              {(['caesar', 'vigenere', 'playfair', 'vigenere_auto', 'railfence', 'monoalphabetic'].includes(algo)) && (
                <div>
                  <label className="text-[10px] font-black text-indigo-600 uppercase tracking-widest mb-3 block flex items-center gap-2"><Lock size={14} /> Dữ liệu nguồn (Văn bản)</label>
                  <textarea 
                    value={formData.text || ''} onChange={e => setFormData({...formData, text: e.target.value})}
                    className="w-full p-5 rounded-2xl border-2 border-indigo-100 focus:border-indigo-500 outline-none text-sm h-32 bg-gradient-to-br from-slate-50 to-indigo-50 transition-all hover:border-indigo-300" 
                    placeholder="Nhập thông điệp..." 
                  />
                </div>
              )}

              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                {CHAPTERS.flatMap(c => c.algorithms).find(a => a.id === algo)?.inputs.map(key => {
                  if (key === 'text') return null;
                  const labels = {
                    key_n: 'Khóa K (Dịch/Hàng)', key_str: 'Từ khóa K (Chuỗi/Bảng)', hex_m: 'Bản tin M (Hex)', hex_k: 'Khóa K (Hex)',
                    h_val: 'Candidate H', a_root: 'Gốc a (Alpha/g)',
                    xa_private: 'Khóa riêng xA', xb_private: 'Khóa riêng xB', x_private: 'Khóa bí mật X', 
                    k_random: 'Số ngẫu nhiên K', m_number: 'Thông điệp M (Số/Hash)', a_base: 'Cơ số a', m_exp: 'Số mũ m', n_mod: 'Modulo n',
                    a_str: 'Mảng A (VD: 2, 3)', n_str: 'Mảng Modulo (VD: 3, 5)', b_val: 'Số b (y)', expr_str: 'Biểu thức (VD: 2+3*4)',
                    c1_val: 'Bản mã C1', c2_val: 'Bản mã C2', r_val: 'Chữ ký r', s_val: 'Chữ ký s', y_public: 'Khóa công khai Y',
                  };
                  return (
                    <div key={key}>
                      <label className="text-[10px] font-black text-indigo-600 uppercase tracking-widest mb-2 block">{labels[key] || key}</label>
                      <input 
                        type="text" value={formData[key] || ''} onChange={e => setFormData({...formData, [key]: e.target.value})}
                        className="w-full p-4 rounded-2xl border-2 border-indigo-100 focus:border-indigo-500 outline-none text-sm bg-gradient-to-br from-slate-50 to-indigo-50 transition-all hover:border-indigo-300" 
                        placeholder={`Nhập ${labels[key] || key}...`} 
                      />
                    </div>
                  );
                })}
              </div>

              {error && <div className="p-5 bg-gradient-to-r from-red-50 to-pink-50 text-red-700 rounded-2xl text-xs border-2 border-red-200 flex gap-3"><AlertCircle size={18} className="flex-shrink-0 mt-0.5"/> <span>{error}</span></div>}

              <button onClick={handleCalculate} className="w-full bg-gradient-to-r from-indigo-600 to-purple-600 hover:from-indigo-700 hover:to-purple-700 text-white font-black py-6 rounded-2xl shadow-xl transition-all flex items-center justify-center gap-3 text-lg hover:shadow-2xl hover:scale-105">
                <Calculator size={26} /> XUẤT KẾT QUẢ CUỐI
              </button>
            </div>
          </div>

          {(output || details) && (
            <div className="mt-10 grid grid-cols-1 gap-8 animate-in zoom-in-95 duration-300">
              {output && (
                <div className="bg-gradient-to-br from-indigo-900 to-slate-900 rounded-3xl p-8 text-white shadow-2xl relative border border-indigo-500/50 overflow-hidden">
                  <div className="flex justify-between items-center mb-6">
                    <span className="text-xs font-black text-indigo-300 uppercase tracking-widest flex items-center gap-2"><Unlock size={16} /> KẾT QUẢ ĐÁP ÁN</span>
                    <button onClick={() => navigator.clipboard.writeText(output)} className="text-xs bg-white/10 hover:bg-white/20 px-4 py-2 rounded-xl flex gap-2 transition hover:scale-105 border border-white/20"><Copy size={14} /> Sao chép</button>
                  </div>
                  <div className="font-mono text-white leading-relaxed text-2xl whitespace-pre-wrap">{output}</div>
                </div>
              )}

              {details && (
                <div className="bg-slate-950 rounded-3xl p-8 text-white shadow-2xl relative border border-slate-700 overflow-hidden">
                   <div className="flex items-center mb-6 border-b border-white/10 pb-4">
                     <Layers size={20} className="text-fuchsia-400 mr-3" />
                     <span className="text-sm font-black text-slate-300 uppercase tracking-widest">CÁC BƯỚC GIẢI CHI TIẾT</span>
                   </div>
                   <div className="font-mono text-indigo-300 break-words leading-loose text-base sm:text-lg whitespace-pre-wrap">
                    {details.split('\n').map((line, idx) => {
                      if (line.startsWith('|')) {
                        if (line.includes('---')) return null;
                        let cells = line.split('|').map(s=>s.trim()).filter(s=>s.length > 0);
                        let isHeader = cells.includes('Q') || cells.includes('A2');
                        return (
                          <div key={idx} style={{ display: 'grid', gridTemplateColumns: `repeat(${cells.length}, minmax(0, 1fr))` }} className={`gap-2 text-center border-b border-indigo-500/20 py-3 ${isHeader ? 'text-slate-300 font-extrabold uppercase text-xs tracking-widest bg-white/5 rounded-t-xl' : 'text-sm font-mono hover:bg-white/5 transition-colors'}`}>
                            {cells.map((c, i) => {
                              let color = '';
                              if (!isHeader) {
                                if (i === 0) color = 'text-white font-bold';
                                else if (i >= 1 && i <= 3) color = 'text-fuchsia-400';
                                else if (i >= 4) color = 'text-cyan-400';
                              }
                              return <span key={i} className={color}>{c}</span>;
                            })}
                          </div>
                        )
                      }
                      if (line.startsWith('[') && line.endsWith(']')) {
                        return <div key={idx} className="text-fuchsia-400 font-black mt-6 mb-2 tracking-widest text-xl border-b border-indigo-500/30 pb-2 inline-block shadow-fuchsia-500/20">{line}</div>;
                      }
                      if (line.startsWith('Bước') || line.startsWith('►')) {
                        return <div key={idx} className="text-cyan-300 font-semibold mt-2 drop-shadow-md">{line}</div>;
                      }
                      if (line.includes('✔')) {
                        return <div key={idx} className="text-emerald-400 font-bold bg-emerald-400/5 inline-block px-1 rounded mx-1">{line}</div>;
                      }
                      if (line.includes('✘')) {
                        return <div key={idx} className="text-pink-500 font-bold bg-pink-500/5 inline-block px-1 rounded mx-1">{line}</div>;
                      }
                      if (line.startsWith('-')) {
                        return <div key={idx} className="text-indigo-200 ml-6 pl-2 border-l-2 border-indigo-400/30">{line}</div>;
                      }
                      return <div key={idx} className="min-h-[1.5rem]">{line}</div>;
                    })}
                   </div>
                </div>
              )}
            </div>
          )}

        </main>
      </div>

      <style>{`
        .custom-scrollbar::-webkit-scrollbar { width: 6px; }
        .custom-scrollbar::-webkit-scrollbar-track { background: transparent; }
        .custom-scrollbar::-webkit-scrollbar-thumb { background: linear-gradient(to bottom, #818cf8, #a78bfa); border-radius: 10px; }
        .custom-scrollbar::-webkit-scrollbar-thumb:hover { background: linear-gradient(to bottom, #6366f1, #9333ea); }
      `}</style>
    </div>
  );
};

export default App;