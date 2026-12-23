# Cryptographic Test Suite

Bộ kiểm thử chức năng các cơ chế mật mã bằng Python, sử dụng dữ liệu tham chiếu công khai và dữ liệu tự sinh. Chương trình xuất kết quả từng phép thử dưới dạng CSV, thông tin môi trường và nguồn dữ liệu dưới dạng JSON, cùng biểu đồ PNG.

## 1. Phạm vi kiểm thử

- **AES-128 / AES-GCM:** đối chiếu kết quả mã hóa, giải mã và kiểm tra việc từ chối dữ liệu không hợp lệ.
- **Diffie–Hellman / X25519:** kiểm tra thiết lập bí mật chung và đối chiếu vector RFC 7748.
- **Schnorr (BIP-340):** kiểm tra tạo và xác minh chữ ký, bao gồm các trường hợp chữ ký không hợp lệ.
- **SHA-256:** đối chiếu giá trị băm chuẩn và khảo sát hiệu ứng thác lũ bằng 100 biến thể một bit.
- **X25519 + HKDF + AES-GCM:** kiểm tra phối hợp thiết lập khóa, dẫn xuất khóa và mã hóa xác thực.

## 2. Cấu trúc mã nguồn

```text
.
├── run_tests.py          # Điều phối kiểm thử và xuất kết quả
├── schnorr.py            # Cài đặt chữ ký Schnorr
├── vectors.py            # Xử lý dữ liệu kiểm thử tham chiếu
├── requirements.txt     # Danh sách thư viện
├── SOURCES.md           # Nguồn dữ liệu
├── README.md
├── .gitignore
└── results/
    └── experiment_01/   # Kết quả lần chạy (nếu đã được lưu)
```

## 3. Cài đặt

Yêu cầu Python 3, Git (nếu tải bằng clone) và kết nối Internet để cài thư viện, tải dữ liệu chuẩn.

### Kali Linux / Debian / WSL

```bash
sudo apt update
sudo apt install python3 python3-venv python3-pip git -y
git clone https://github.com/HDIEN2802/PHUONG_PHAP_NGHIEN_CUU_KHOA_HOC.git
cd PHUONG_PHAP_NGHIEN_CUU_KHOA_HOC
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Nếu đã tải mã nguồn dưới dạng ZIP, giải nén và mở terminal tại thư mục chứa `run_tests.py`, sau đó thực hiện các lệnh tạo môi trường ảo và cài thư viện.

### Windows (PowerShell)

Sau khi cài Python và tải mã nguồn, mở PowerShell tại thư mục chứa `run_tests.py`:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe run_tests.py --help
```

Trên Windows có thể dùng `.\.venv\Scripts\python.exe` thay cho `python` trong các lệnh bên dưới.

## 4. Chạy kiểm thử

```bash
python run_tests.py --help
python run_tests.py
```

Chỉ định thư mục kết quả mới:

```bash
python run_tests.py --out results/experiment_02
```

| Tùy chọn | Ý nghĩa |
|---|---|
| `--data-dir DATA_DIR` | Chỉ định thư mục dữ liệu kiểm thử |
| `--out OUT` | Chỉ định thư mục kết quả mới; mặc định tạo thư mục theo thời điểm chạy |
| `--refresh` | Tải lại các gói dữ liệu kiểm thử |
| `--local-only` | Chỉ chạy các trường hợp nhúng sẵn và tự sinh, không tải dữ liệu chuẩn bên ngoài |

Ví dụ tải lại dữ liệu và chạy đầy đủ:

```bash
python run_tests.py --refresh --out results/experiment_03
```

Sử dụng tên thư mục kết quả chưa tồn tại để giữ nguyên các lần chạy trước. Chế độ `--local-only` không thay thế lần chạy đầy đủ với dữ liệu tham chiếu.

## 5. Tệp kết quả

| Tệp | Nội dung |
|---|---|
| `aes_results.csv` | Kết quả AES |
| `x25519_results.csv` | Kết quả Diffie–Hellman và X25519 |
| `schnorr_results.csv` | Kết quả Schnorr |
| `sha256_results.csv` | Kết quả đối chiếu SHA-256 |
| `sha256_avalanche.csv` | Khoảng cách Hamming từng mẫu |
| `sha256_statistics.csv` | Thống kê hiệu ứng thác lũ |
| `integrated_results.csv` | Kết quả kiểm thử kết hợp |
| `all_results.csv` | Kết quả chức năng tổng hợp |
| `summary.csv` | Số PASS, FAIL, SKIP theo nhóm |
| `environment.json` | Thông tin môi trường chạy |
| `sources.json` | Thông tin nguồn dữ liệu |
| `standard_results.png` | Biểu đồ kiểm thử chuẩn |
| `sha256_avalanche.png` | Biểu đồ phân bố số bit thay đổi |

Các cột `expected` và `actual` thể hiện kết quả kỳ vọng và thực tế; `status` thể hiện trạng thái kiểm thử:

- **PASS:** hành vi thực tế đúng kỳ vọng, kể cả việc từ chối đầu vào không hợp lệ.
- **FAIL:** hành vi thực tế không đúng kỳ vọng.
- **SKIP:** trường hợp không được thực hiện.

Đọc kết quả trên Linux/WSL:

```bash
cat results/experiment_01/summary.csv
cat results/experiment_01/sha256_statistics.csv
```

Thay `experiment_01` bằng tên thư mục của lần chạy cần xem.

## 6. Kết quả tham chiếu

Lần chạy ngày 23/12/2026 trên Kali Linux WSL, Python 3.14.10, cryptography 50.0.0, NumPy 2.5.5 và Matplotlib 3.10.8:

| Nhóm | PASS | FAIL | SKIP |
|---|---:|---:|---:|
| AES-GCM (NIST) | 30 | 0 | 0 |
| Schnorr (BIP-340) | 19 | 0 | 0 |
| SHA-256 (NIST) | 20 | 0 | 0 |
| X25519 (RFC 7748) | 3 | 0 | 0 |
| AES-128 (FIPS) | 1 | 0 | 0 |
| AES-GCM tự sinh | 40 | 0 | 0 |
| Diffie–Hellman minh họa | 1 | 0 | 0 |
| X25519 tự sinh | 20 | 0 | 0 |
| Schnorr tự sinh | 40 | 0 | 0 |
| SHA-256 giá trị đã biết | 1 | 0 | 0 |
| Kiểm thử kết hợp | 140 | 0 | 0 |
| **Tổng** | **315** | **0** | **0** |

Trong đó, bốn nhóm vector chuẩn đầu tiên có tổng cộng 72 trường hợp. Khảo sát hiệu ứng thác lũ được thống kê riêng, không cộng vào 315 phép kiểm thử chức năng.

### Hiệu ứng thác lũ SHA-256

Thông điệp gốc gồm 32 byte có giá trị từ 0 đến 31. Mỗi biến thể đảo một bit của thông điệp gốc. Khoảng cách Hamming giữa hai giá trị băm 256 bit được dùng để tính tỷ lệ bit thay đổi.

| Chỉ số | Giá trị |
|---|---:|
| Số mẫu | 100 |
| Nhỏ nhất | 110 bit |
| Lớn nhất | 151 bit |
| Trung bình | 127,24 bit |
| Độ lệch chuẩn mẫu | 7,0983 bit |
| Tỷ lệ thay đổi trung bình | 49,703125% |

Kết quả trung bình gần mức tham chiếu 128 bit (50%). Đây là quan sát trên tập mẫu đã chọn, không phải chứng minh tính an toàn của hàm băm.

## 7. Nguồn dữ liệu

- [NIST CAVP – Block Cipher Modes](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/cavp-testing-block-cipher-modes)
- [NIST CAVP – Secure Hashing](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing)
- [RFC 7748 – Elliptic Curves for Security, mục 5.2 và 6.1](https://datatracker.ietf.org/doc/html/rfc7748)
- [BIP-340 – Schnorr Signatures](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki)
- [BIP-340 Test Vectors](https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv)
- [FIPS 197 – AES](https://csrc.nist.gov/pubs/fips/197/final)
- [RFC 5869 – HKDF](https://datatracker.ietf.org/doc/html/rfc5869)

Xem thêm `SOURCES.md` và `sources.json` của lần chạy tương ứng.

## 8. Giới hạn và lưu ý

- Kết quả chỉ phản ánh các trường hợp đã kiểm thử, không thay thế chứng nhận CAVP hoặc đánh giá bảo mật độc lập.
- Không dùng số lượng PASS để xếp hạng độ an toàn giữa các thuật toán có chức năng khác nhau.
- Kiểm thử kết hợp không phải một giao thức truyền thông hoàn chỉnh có xác thực danh tính.
- Không sử dụng cài đặt Schnorr trong bộ kiểm thử để bảo vệ dữ liệu hoặc khóa bí mật thực tế.
- Không đưa token, khóa riêng thực tế, `.git`, `.venv` hoặc `__pycache__` lên repository.

Nếu gặp lỗi `externally-managed-environment` trên Kali, kích hoạt môi trường ảo và sử dụng `python -m pip install -r requirements.txt` thay cho `pip install`. Không cần vô hiệu hóa cơ chế bảo vệ Python hệ thống.
