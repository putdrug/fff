import tkinter as tk
from tkinter import ttk, filedialog, scrolledtext, messagebox
import hashlib
import base64
import binascii
from ecdsa import SigningKey, SECP256k1
import base58
from Crypto.Hash import keccak
from web3 import Web3
import nacl.signing
import nacl.encoding


class CryptoKeyAnalyzer:
    def __init__(self, root):
        self.root = root
        self.root.title("Cryptocurrency Private Key Analyzer")
        self.root.geometry("1200x700")
        
        self.create_widgets()
        
    def create_widgets(self):
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(0, weight=1)
        main_frame.rowconfigure(3, weight=1)
        
        title_label = ttk.Label(main_frame, text="Cryptocurrency Private Key Analyzer", 
                                font=('Arial', 16, 'bold'))
        title_label.grid(row=0, column=0, columnspan=3, pady=10)
        
        input_frame = ttk.LabelFrame(main_frame, text="Input Private Key", padding="10")
        input_frame.grid(row=1, column=0, columnspan=3, sticky=(tk.W, tk.E), pady=5)
        input_frame.columnconfigure(1, weight=1)
        
        ttk.Label(input_frame, text="Private Key:").grid(row=0, column=0, sticky=tk.W, padx=5)
        self.key_entry = ttk.Entry(input_frame, width=70)
        self.key_entry.grid(row=0, column=1, sticky=(tk.W, tk.E), padx=5)
        
        analyze_btn = ttk.Button(input_frame, text="Analyze Key", command=self.analyze_single_key)
        analyze_btn.grid(row=0, column=2, padx=5)
        
        file_frame = ttk.LabelFrame(main_frame, text="Batch Processing", padding="10")
        file_frame.grid(row=2, column=0, columnspan=3, sticky=(tk.W, tk.E), pady=5)
        
        upload_btn = ttk.Button(file_frame, text="Upload File (One Key Per Line)", 
                                command=self.upload_file)
        upload_btn.grid(row=0, column=0, padx=5)
        
        clear_btn = ttk.Button(file_frame, text="Clear Results", command=self.clear_results)
        clear_btn.grid(row=0, column=1, padx=5)
        
        results_frame = ttk.LabelFrame(main_frame, text="Analysis Results", padding="10")
        results_frame.grid(row=3, column=0, columnspan=3, sticky=(tk.W, tk.E, tk.N, tk.S), pady=5)
        results_frame.columnconfigure(0, weight=1)
        results_frame.rowconfigure(0, weight=1)
        
        tree_scroll = ttk.Scrollbar(results_frame)
        tree_scroll.grid(row=0, column=1, sticky=(tk.N, tk.S))
        
        self.results_tree = ttk.Treeview(results_frame, 
                                         columns=('Input', 'Detected', 'Hex', 'WIF', 'WIF_Compressed', 
                                                  'Base64', 'Decimal', 'Address'),
                                         show='headings',
                                         yscrollcommand=tree_scroll.set)
        tree_scroll.config(command=self.results_tree.yview)
        
        self.results_tree.heading('Input', text='Input Data')
        self.results_tree.heading('Detected', text='Crypto Type')
        self.results_tree.heading('Hex', text='Hex Format')
        self.results_tree.heading('WIF', text='WIF')
        self.results_tree.heading('WIF_Compressed', text='WIF Compressed')
        self.results_tree.heading('Base64', text='Base64')
        self.results_tree.heading('Decimal', text='Decimal')
        self.results_tree.heading('Address', text='Address')
        
        self.results_tree.column('Input', width=150)
        self.results_tree.column('Detected', width=100)
        self.results_tree.column('Hex', width=150)
        self.results_tree.column('WIF', width=120)
        self.results_tree.column('WIF_Compressed', width=120)
        self.results_tree.column('Base64', width=120)
        self.results_tree.column('Decimal', width=100)
        self.results_tree.column('Address', width=200)
        
        self.results_tree.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        status_frame = ttk.Frame(main_frame)
        status_frame.grid(row=4, column=0, columnspan=3, sticky=(tk.W, tk.E), pady=5)
        
        self.status_label = ttk.Label(status_frame, text="Ready", relief=tk.SUNKEN)
        self.status_label.pack(fill=tk.X)
        
    def normalize_key(self, key_input):
        key_input = key_input.strip()
        
        key_input = ''.join(key_input.split())
        
        if key_input.startswith('0x') or key_input.startswith('0X'):
            if len(key_input) == 66 and all(c in '0123456789abcdefABCDEFxX' for c in key_input):
                return bytes.fromhex(key_input[2:]), 'hex_prefixed'
        
        if all(c in '0123456789abcdefABCDEF' for c in key_input):
            if len(key_input) == 64:
                return bytes.fromhex(key_input), 'hex'
        
        try:
            if key_input.startswith('5') or key_input.startswith('K') or key_input.startswith('L'):
                decoded = base58.b58decode_check(key_input)
                if decoded[0:1] == b'\x80':
                    if len(decoded) == 33:
                        return decoded[1:], 'wif'
                    elif len(decoded) == 34 and decoded[-1] == 0x01:
                        return decoded[1:-1], 'wif_compressed'
        except:
            pass
        
        try:
            decoded = base58.b58decode(key_input)
            if len(decoded) == 64:
                return decoded[:32], 'solana_base58'
            elif len(decoded) == 32:
                return decoded, 'base58_32'
        except:
            pass
        
        try:
            decoded = base64.b64decode(key_input)
            if len(decoded) == 32:
                return decoded, 'base64'
        except:
            pass
        
        try:
            num = int(key_input)
            key_bytes = num.to_bytes(32, byteorder='big')
            return key_bytes, 'decimal'
        except:
            pass
        
        return None, None
    
    def detect_crypto_type(self, private_key_bytes, format_hint=None):
        detected_types = []
        
        try:
            w3 = Web3()
            account = w3.eth.account.from_key(private_key_bytes)
            eth_address = account.address
            detected_types.append(('Ethereum/USDT-ERC20', eth_address))
        except:
            pass
        
        try:
            sk = SigningKey.from_string(private_key_bytes, curve=SECP256k1)
            vk = sk.get_verifying_key()
            public_key = b'\04' + vk.to_string()
            
            sha256_hash = hashlib.sha256(public_key).digest()
            ripemd160 = hashlib.new('ripemd160', sha256_hash).digest()
            
            btc_address = base58.b58encode_check(b'\x00' + ripemd160).decode()
            detected_types.append(('Bitcoin', btc_address))
            
            ltc_address = base58.b58encode_check(b'\x30' + ripemd160).decode()
            detected_types.append(('Litecoin', ltc_address))
            
            doge_address = base58.b58encode_check(b'\x1e' + ripemd160).decode()
            detected_types.append(('Dogecoin', doge_address))
            
            keccak_hash = keccak.new(digest_bits=256)
            keccak_hash.update(public_key[1:])
            address_hash = keccak_hash.digest()
            
            tron_address_bytes = b'\x41' + address_hash[-20:]
            checksum = hashlib.sha256(hashlib.sha256(tron_address_bytes).digest()).digest()[:4]
            tron_address = base58.b58encode(tron_address_bytes + checksum).decode()
            detected_types.append(('TRON/USDT-TRC20', tron_address))
        except:
            pass
        
        try:
            signing_key = nacl.signing.SigningKey(private_key_bytes)
            verify_key = signing_key.verify_key
            solana_address = base58.b58encode(bytes(verify_key)).decode()
            detected_types.append(('Solana', solana_address))
        except:
            pass
        
        try:
            signing_key = nacl.signing.SigningKey(private_key_bytes)
            verify_key = signing_key.verify_key
            ton_pubkey = bytes(verify_key)
            ton_address = base58.b58encode(ton_pubkey).decode()
            detected_types.append(('TON', ton_address))
        except:
            pass
        
        if not detected_types:
            return 'Unknown', []
        
        if format_hint == 'hex_prefixed':
            eth_types = [t for t in detected_types if 'Ethereum' in t[0]]
            if eth_types:
                eth_addresses = [addr for name, addr in eth_types]
                other_addresses = [addr for name, addr in detected_types if 'Ethereum' not in name]
                return eth_types[0][0], eth_addresses + other_addresses
        
        if format_hint in ['wif', 'wif_compressed']:
            btc_types = [t for t in detected_types if t[0] in ['Bitcoin', 'Litecoin', 'Dogecoin']]
            if btc_types:
                btc_names = '/'.join([name for name, _ in btc_types])
                btc_addresses = [addr for name, addr in btc_types]
                other_addresses = [addr for name, addr in detected_types if name not in ['Bitcoin', 'Litecoin', 'Dogecoin']]
                return btc_names, btc_addresses + other_addresses
        
        if format_hint in ['solana_base58', 'base58_32']:
            sol_types = [t for t in detected_types if t[0] in ['Solana', 'TON']]
            if sol_types:
                sol_names = '/'.join([name for name, _ in sol_types])
                sol_addresses = [addr for name, addr in sol_types]
                other_addresses = [addr for name, addr in detected_types if name not in ['Solana', 'TON']]
                return sol_names, sol_addresses + other_addresses
        
        all_addresses = [addr for _, addr in detected_types]
        all_types = '/'.join([name for name, _ in detected_types])
        return all_types, all_addresses
    
    def private_key_to_wif(self, private_key_bytes, compressed=False, version=0x80):
        if compressed:
            extended_key = bytes([version]) + private_key_bytes + b'\x01'
        else:
            extended_key = bytes([version]) + private_key_bytes
        
        return base58.b58encode_check(extended_key).decode()
    
    def analyze_key(self, key_input):
        private_key_bytes, format_hint = self.normalize_key(key_input)
        
        if private_key_bytes is None:
            return None
        
        crypto_type, addresses = self.detect_crypto_type(private_key_bytes, format_hint)
        
        hex_format = private_key_bytes.hex()
        
        wif_format = self.private_key_to_wif(private_key_bytes, compressed=False)
        wif_compressed = self.private_key_to_wif(private_key_bytes, compressed=True)
        
        base64_format = base64.b64encode(private_key_bytes).decode()
        
        decimal_format = int.from_bytes(private_key_bytes, byteorder='big')
        
        primary_address = addresses[0] if addresses else 'N/A'
        
        return {
            'input': key_input[:30] + '...' if len(key_input) > 30 else key_input,
            'crypto_type': crypto_type,
            'hex': hex_format,
            'wif': wif_format,
            'wif_compressed': wif_compressed,
            'base64': base64_format,
            'decimal': str(decimal_format)[:20] + '...',
            'address': primary_address
        }
    
    def analyze_single_key(self):
        key_input = self.key_entry.get()
        
        if not key_input:
            messagebox.showwarning("Warning", "Please enter a private key")
            return
        
        result = self.analyze_key(key_input)
        
        if result is None:
            messagebox.showerror("Error", "Invalid private key format. Could not parse the input.")
            self.status_label.config(text="Error: Invalid key format")
            return
        
        self.results_tree.insert('', 0, values=(
            result['input'],
            result['crypto_type'],
            result['hex'],
            result['wif'],
            result['wif_compressed'],
            result['base64'],
            result['decimal'],
            result['address']
        ))
        
        self.status_label.config(text=f"Analyzed 1 key - Detected as {result['crypto_type']}")
    
    def upload_file(self):
        file_path = filedialog.askopenfilename(
            title="Select file with private keys",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
        )
        
        if not file_path:
            return
        
        try:
            with open(file_path, 'r') as f:
                lines = f.readlines()
            
            success_count = 0
            error_count = 0
            
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                
                result = self.analyze_key(line)
                
                if result is None:
                    error_count += 1
                    continue
                
                self.results_tree.insert('', 'end', values=(
                    result['input'],
                    result['crypto_type'],
                    result['hex'],
                    result['wif'],
                    result['wif_compressed'],
                    result['base64'],
                    result['decimal'],
                    result['address']
                ))
                
                success_count += 1
            
            self.status_label.config(text=f"Processed {success_count} keys successfully, {error_count} errors")
            
            if error_count > 0:
                messagebox.showinfo("Info", 
                                    f"Processed {success_count} keys successfully.\n{error_count} keys could not be parsed.")
        
        except Exception as e:
            messagebox.showerror("Error", f"Error reading file: {str(e)}")
            self.status_label.config(text="Error reading file")
    
    def clear_results(self):
        for item in self.results_tree.get_children():
            self.results_tree.delete(item)
        self.status_label.config(text="Results cleared")


def main():
    root = tk.Tk()
    app = CryptoKeyAnalyzer(root)
    root.mainloop()


if __name__ == "__main__":
    main()
