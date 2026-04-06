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
    
    title: "Chương 3: Số học đồng dư & Cổ điển",
    algorithms: [
      { id: 'caesar', name: 'Caesar Cipher', inputs: ['text', 'key_n'] },
      { id: 'vigenere', name: 'Vigenère (Repeating Key)', inputs: ['text', 'key_str'] },
      { id: 'playfair', name: 'Playfair Cipher', inputs: ['text', 'key_str'] },
      { id: 'mod_pow', name: 'Lũy thừa Modulo', inputs: ['a_base', 'm_exp', 'n_mod'] },
      { id: 'mod_inv', name: 'Nghịch đảo Modulo', inputs: ['a_base', 'n_mod'] },
      { id: 'euler', name: 'Hàm số Euler Phi(n)', inputs: ['n_mod'] },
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
      { id: 'elgamal', name: 'Hệ mã ElGamal', inputs: ['p_val', 'a_root', 'x_private', 'k_random', 'm_number'] },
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

  const runAES = (hexM, hexK) => {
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

    state = state.map((b, i) => b ^ w[i]);
    for (let r = 1; r < 10; r++) {
      state = mixColumns(shiftRows(subBytes(state))).map((b, i) => b ^ w[r * 16 + i]);
    }
    state = shiftRows(subBytes(state)).map((b, i) => b ^ w[160 + i]);
    return state.map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  };

  const runDES = (hexM, hexK) => {
    const hexToBits = h => h.replace(/\s/g, '').split('').map(c => parseInt(c, 16).toString(2).padStart(4, '0')).join('');
    const bitsToHex = b => b.match(/.{4}/g).map(s => parseInt(s, 2).toString(16)).join('').toUpperCase();
    const permute = (bits, table) => table.map(i => bits[i - 1]).join('');

    let m = hexToBits(hexM);
    let k = hexToBits(hexK);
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
      let xor = e.split('').map((b, j) => b ^ kn[i][j]).join('');
      let sboxOut = "";
      for (let j = 0; j < 8; j++) {
        let chunk = xor.substr(j * 6, 6);
        let row = parseInt(chunk[0] + chunk[5], 2), col = parseInt(chunk.substr(1, 4), 2);
        sboxOut += DES_TABLES.S[j][row][col].toString(2).padStart(4, '0');
      }
      r = permute(sboxOut, DES_TABLES.P).split('').map((b, j) => b ^ oldL[j]).join('');
    }
    return bitsToHex(permute(r + l, DES_TABLES.FP));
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
      if (!used.has(c) && /[A-Z]/.test(c)) {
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
    for (let i = 0; i < clean.length; i += 2) {
      if (i + 1 < clean.length) {
        pairs.push([clean[i], clean[i + 1]]);
      } else {
        pairs.push([clean[i], 'X']);
      }
    }

    let result = '';
    for (let [c1, c2] of pairs) {
      let [r1, c1_] = findPos(c1), [r2, c2_] = findPos(c2);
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

  const runElGamal = (p, g, x, k, m, isEncrypt) => {
    const pp = BigInt(p), gg = BigInt(g), xx = BigInt(x), kk = BigInt(k), mm = BigInt(m);
    if (isEncrypt) {
      const y = power(gg, xx, pp);
      const C1 = power(gg, kk, pp);
      const S = power(y, kk, pp);
      const C2 = (mm * S) % pp;
      return `C1=${C1.toString()} C2=${C2.toString()}`;
    } else {
      return `Decrypt chưa implement`;
    }
  };

  const handleCalculate = () => {
    setError(''); setOutput('');
    try {
      const fd = formData;
      let res = "";
      switch (algo) {
        case 'aes': res = runAES(fd.hex_m || "", fd.hex_k || ""); break;
        case 'des': res = runDES(fd.hex_m || "", fd.hex_k || ""); break;
        case 'mod_pow': res = power(fd.a_base, fd.m_exp, fd.n_mod).toString(); break;
        case 'mod_inv': 
          const inv = getModInverse(fd.a_base, fd.n_mod);
          res = inv === BigInt(0) ? "Không tồn tại" : inv.toString();
          break;
        case 'euler':
          let n = parseInt(fd.n_mod);
          let phi = n;
          for (let i = 2; i * i <= n; i++) {
            if (n % i === 0) {
              while (n % i === 0) n /= i;
              phi -= phi / i;
            }
          }
          if (n > 1) phi -= phi / n;
          res = phi.toString();
          break;
        case 'rsa':
          const nVal = BigInt(fd.p_val) * BigInt(fd.q_val);
          if (mode === 'encrypt') res = power(fd.m_number, fd.e_val, nVal).toString();
          else {
            const phiN = (BigInt(fd.p_val) - BigInt(1)) * (BigInt(fd.q_val) - BigInt(1));
            res = power(fd.m_number, getModInverse(fd.e_val, phiN), nVal).toString();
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
        case 'playfair':
          res = runPlayfair(fd.text || "", fd.key_str || "", mode === 'encrypt');
          break;
        case 'elgamal':
          res = runElGamal(fd.p_val, fd.a_root, fd.x_private, fd.k_random, fd.m_number, mode === 'encrypt');
          break;
        case 'diffie':
          const sharedA = power(fd.a_root, fd.xa_private, fd.p_val);
          const sharedB = power(fd.a_root, fd.xb_private, fd.p_val);
          const sharedSecret = power(sharedB, fd.xa_private, fd.p_val);
          res = `A: ${sharedA.toString()} | B: ${sharedB.toString()} | Secret: ${sharedSecret.toString()}`;
          break;
        default: res = "Vui lòng chọn thuật toán.";
      }
      setOutput(res);
    } catch (err) { setError("Dữ liệu nhập không hợp lệ hoặc sai định dạng."); }
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-50 via-indigo-50 to-purple-50 font-sans text-slate-900 flex overflow-hidden">
      {/* SIDEBAR DYNAMIC */}
      <aside 
        onMouseEnter={() => setIsSidebarOpen(true)} onMouseLeave={() => setIsSidebarOpen(false)}
        className={`fixed left-0 top-0 h-full bg-gradient-to-b from-indigo-900 via-indigo-800 to-purple-900 text-white z-[60] transition-all duration-300 shadow-2xl ${isSidebarOpen ? 'w-72' : 'w-16'}`}
      >
        <div className="flex flex-col h-full">
          <div className="h-16 flex items-center px-4 border-b border-white/10 shrink-0 overflow-hidden bg-white/5 backdrop-blur">
            <Shield size={24} className="min-w-[32px] text-indigo-300" />
              <span className={`ml-3 font-bold text-lg whitespace-nowrap transition-opacity ${isSidebarOpen ? 'opacity-100' : 'opacity-0'}`}>CYPTO</span>
          </div>
          <div className="flex-1 overflow-y-auto py-6 custom-scrollbar">
            {CHAPTERS.map((chap, cIdx) => (
              <div key={cIdx} className="mb-8">
                <div className={`px-4 mb-3 text-[10px] font-black text-indigo-300 uppercase tracking-widest ${isSidebarOpen ? 'opacity-100' : 'opacity-0'} transition-opacity`}>{chap.title}</div>
                <nav className="space-y-1 px-2">
                  {chap.algorithms.map((a) => (
                    <button
                      key={a.id} onClick={() => { setAlgo(a.id); setOutput(''); setFormData({}); }}
                      className={`w-full flex items-center p-3 rounded-xl transition-all group relative hover:translate-x-1 ${algo === a.id ? 'bg-white/15 text-white font-bold shadow-lg' : 'text-indigo-200 hover:bg-white/5 hover:text-white'}`}
                    >
                      <div className="min-w-[32px] flex justify-center">{algo === a.id ? <Key size={18} className="text-indigo-300" /> : <Hash size={18} />}</div>
                      <span className={`ml-3 text-xs whitespace-nowrap transition-opacity ${isSidebarOpen ? 'opacity-100' : 'opacity-0'}`}>{a.name}</span>
                    </button>
                  ))}
                </nav>
              </div>
            ))}
          </div>
        </div>
      </aside>

      <div className={`flex-1 transition-all duration-300 h-screen overflow-y-auto ${isSidebarOpen ? 'ml-72' : 'ml-16'}`}>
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
              {['aes', 'des', 'rsa', 'caesar', 'vigenere', 'playfair'].includes(algo) && (
                <div className="flex bg-gradient-to-r from-slate-100 to-indigo-50 p-1.5 rounded-2xl shadow-lg border border-indigo-200/50">
                  <button onClick={() => setMode('encrypt')} className={`px-6 py-2 rounded-xl text-xs font-bold transition-all ${mode === 'encrypt' ? 'bg-gradient-to-r from-indigo-600 to-purple-600 shadow-lg text-white' : 'text-slate-500 hover:text-slate-700'}`}>🔒 MÃ HÓA</button>
                  <button onClick={() => setMode('decrypt')} className={`px-6 py-2 rounded-xl text-xs font-bold transition-all ${mode === 'decrypt' ? 'bg-gradient-to-r from-indigo-600 to-purple-600 shadow-lg text-white' : 'text-slate-500 hover:text-slate-700'}`}>🔓 GIẢI MÃ</button>
                </div>
              )}
            </div>

            <div className="space-y-8 relative z-10">
              {(['caesar', 'vigenere', 'playfair'].includes(algo)) && (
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
                    key_n: 'Khóa K (Dịch chuyển)', key_str: 'Từ khóa K (Chuỗi)', hex_m: 'Bản tin M (Hex)', hex_k: 'Khóa K (Hex)',
                    p_val: 'Số nguyên tố p', q_val: 'Số nguyên tố q', e_val: 'Số e', a_root: 'Gốc alpha (a)',
                    xa_private: 'Khóa riêng xA', xb_private: 'Khóa riêng xB', x_private: 'Khóa bí mật x', 
                    k_random: 'Số ngẫu nhiên k', m_number: 'Thông điệp M (Số)', a_base: 'Cơ số a', m_exp: 'Số mũ m', n_mod: 'Modulo n',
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

          {output && (
            <div className="mt-10 bg-gradient-to-br from-slate-900 to-slate-800 rounded-3xl p-10 text-white shadow-2xl relative border border-indigo-500/50 animate-in zoom-in-95 duration-300 overflow-hidden">
              <div className="absolute top-0 right-0 w-40 h-40 bg-indigo-500 rounded-full blur-3xl opacity-10"></div>
              <div className="flex justify-between items-center mb-6 relative z-10">
                <span className="text-[10px] font-bold text-slate-400 uppercase tracking-widest flex items-center gap-2"><Unlock size={14} /> KẾT QUẢ ĐÁP ÁN</span>
                <button 
                  onClick={() => navigator.clipboard.writeText(output)}
                  className="text-xs bg-white/15 hover:bg-white/25 px-4 py-2 rounded-xl flex items-center gap-2 transition-all hover:scale-105 border border-white/20"
                >
                  <Copy size={14} /> Sao chép
                </button>
              </div>
              <div className="font-mono text-indigo-300 break-all leading-loose text-2xl uppercase tracking-wider relative z-10 bg-slate-950/50 p-6 rounded-2xl border border-indigo-500/30">{output}</div>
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