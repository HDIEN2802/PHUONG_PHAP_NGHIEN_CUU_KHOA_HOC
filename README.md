
# Cryptographic Test Suite

Bộ kiểm thử chức năng các thuật toán và cơ chế mật mã hiện đại bằng Python, sử dụng dữ liệu tham chiếu công khai và dữ liệu tự sinh.

Chương trình hỗ trợ kiểm thử, thống kê kết quả, xuất dữ liệu CSV, thông tin môi trường JSON và biểu đồ PNG.

## 1. Phạm vi kiểm thử

- **AES-128 / AES-GCM:** Kiểm tra mã hóa, giải mã và xác thực dữ liệu.
- **Diffie–Hellman:** Kiểm tra quá trình thiết lập bí mật chung.
- **X25519:** Kiểm tra trao đổi khóa theo RFC 7748.
- **Schnorr:** Kiểm tra tạo và xác minh chữ ký số theo BIP-340.
- **SHA-256:** Kiểm tra giá trị băm và khảo sát hiệu ứng thác lũ.
- **X25519 + HKDF + AES-GCM:** Kiểm tra sự kết hợp giữa trao đổi khóa, dẫn xuất khóa và mã hóa xác thực.

## 2. Cấu trúc repository

```text
PHUONG_PHAP_NGHIEN_CUU_KHOA_HOC/
├── run_tests.py
├── schnorr.py
├── vectors.py
├── requirements.txt
├── SOURCES.md
├── README.md
├── .gitignore
└── results/
    └── experiment_01/
        ├── aes_results.csv
        ├── all_results.csv
        ├── environment.json
        ├── integrated_results.csv
        ├── schnorr_results.csv
        ├── sha256_avalanche.csv
        ├── sha256_avalanche.png
        ├── sha256_results.csv
        ├── sha256_statistics.csv
        ├── sources.json
        ├── standard_results.png
        ├── summary.csv
        └── x25519_results.csv
```

## 3. Môi trường thực nghiệm

| Thành phần | Phiên bản |
|---|---|
| Hệ điều hành | Kali Linux Rolling 2026.2 |
| Môi trường | Windows Subsystem for Linux (WSL) |
| Python | 3.14.10 |
| pip | 26.3 |
| cryptography | 50.0.0 |
| NumPy | 2.5.5 |
| Matplotlib | 3.10.8 |

## 4. Hướng dẫn cài đặt

### Kali Linux / Ubuntu / WSL

Cài đặt các công cụ cần thiết:

```bash
sudo apt update
sudo apt install python3 python3-pip python3-venv git -y
```

Tải mã nguồn:

```bash
git clone https://github.com/HDIEN2802/PHUONG_PHAP_NGHIEN_CUU_KHOA_HOC.git
```

Di chuyển vào thư mục:

```bash
cd PHUONG_PHAP_NGHIEN_CUU_KHOA_HOC
```

Tạo môi trường Python ảo:

```bash
python3 -m venv .venv
```

Kích hoạt môi trường:

```bash
source .venv/bin/activate
```

Cài đặt thư viện:

```bash
python -m pip install -r requirements.txt
```

### Windows PowerShell

```powershell
git clone https://github.com/HDIEN2802/PHUONG_PHAP_NGHIEN_CUU_KHOA_HOC.git
cd PHUONG_PHAP_NGHIEN_CUU_KHOA_HOC
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## 5. Hướng dẫn chạy chương trình

Chạy toàn bộ kiểm thử:

```bash
python run_tests.py
```

Chỉ định thư mục lưu kết quả:

```bash
python run_tests.py --out results/experiment_02
```

Xem các tùy chọn:

```bash
python run_tests.py --help
```

| Tham số | Chức năng |
|---|---|
| `--out` | Chỉ định thư mục lưu kết quả |
| `--data-dir` | Chỉ định thư mục dữ liệu kiểm thử |
| `--refresh` | Tải lại dữ liệu kiểm thử |
| `--local-only` | Chạy kiểm thử nội bộ, không tải dữ liệu chuẩn bên ngoài |
| `--help` | Hiển thị hướng dẫn |

Nên sử dụng thư mục mới cho mỗi lần chạy để bảo toàn kết quả trước đó.

## 6. Kết quả thực nghiệm

### 6.1. Tổng hợp kết quả

| Nhóm kiểm thử | PASS | FAIL | SKIP |
|---|---:|---:|---:|
| AES-GCM (NIST) | 30 | 0 | 0 |
| Schnorr (BIP-340) | 19 | 0 | 0 |
| SHA-256 (NIST) | 20 | 0 | 0 |
| X25519 (RFC 7748) | 3 | 0 | 0 |
| AES-128 (FIPS) | 1 | 0 | 0 |
| AES-GCM tự sinh | 40 | 0 | 0 |
| Diffie–Hellman | 1 | 0 | 0 |
| X25519 tự sinh | 20 | 0 | 0 |
| Schnorr tự sinh | 40 | 0 | 0 |
| SHA-256 giá trị đã biết | 1 | 0 | 0 |
| Kiểm thử kết hợp | 140 | 0 | 0 |
| **Tổng cộng** | **315** | **0** | **0** |

- Tổng số phép kiểm thử chức năng: 315.
- Số phép kiểm thử thành công: 315.
- Số phép kiểm thử thất bại: 0.
- Tỷ lệ thành công: 100%.

Trong đó, 72 trường hợp thuộc bốn nhóm dữ liệu tham chiếu NIST AES-GCM, NIST SHA-256, RFC 7748 và BIP-340.

### 6.2. Biểu đồ kết quả kiểm thử chuẩn

![Standard Test Results](results/experiment_01/standard_results.png)

### 6.3. Hiệu ứng thác lũ SHA-256

Thông điệp gốc gồm 32 byte có giá trị từ 0 đến 31. Chương trình tạo 100 biến thể bằng cách đảo một bit của thông điệp gốc, sau đó tính khoảng cách Hamming giữa các giá trị băm.

| Chỉ số | Kết quả |
|---|---:|
| Số mẫu khảo sát | 100 |
| Độ dài giá trị băm | 256 bit |
| Số bit thay đổi nhỏ nhất | 110 |
| Số bit thay đổi lớn nhất | 151 |
| Số bit thay đổi trung bình | 127.24 |
| Độ lệch chuẩn mẫu | 7.0983 |
| Tỷ lệ thay đổi trung bình | 49.703125% |
| Tỷ lệ tham chiếu lý tưởng | 50% |

![SHA-256 Avalanche Effect](results/experiment_01/sha256_avalanche.png)

Kết quả cho thấy tỷ lệ thay đổi trung bình gần mức tham chiếu 50%. Đây là kết quả quan sát trên tập mẫu đã chọn, không phải chứng minh tính an toàn của SHA-256.

100 mẫu khảo sát hiệu ứng thác lũ được thống kê riêng, không tính vào 315 phép kiểm thử chức năng.

## 7. Giải thích các tệp kết quả

| Tệp | Nội dung |
|---|---|
| `aes_results.csv` | Kết quả kiểm thử AES |
| `x25519_results.csv` | Kết quả Diffie–Hellman và X25519 |
| `schnorr_results.csv` | Kết quả kiểm thử chữ ký Schnorr |
| `sha256_results.csv` | Kết quả kiểm thử SHA-256 |
| `sha256_avalanche.csv` | Kết quả từng mẫu hiệu ứng thác lũ |
| `sha256_statistics.csv` | Thống kê hiệu ứng thác lũ |
| `integrated_results.csv` | Kết quả kiểm thử kết hợp |
| `all_results.csv` | Tổng hợp các phép kiểm thử chức năng |
| `summary.csv` | Thống kê PASS, FAIL và SKIP |
| `environment.json` | Thông tin môi trường thực nghiệm |
| `sources.json` | Thông tin nguồn dữ liệu |
| `standard_results.png` | Biểu đồ kết quả kiểm thử chuẩn |
| `sha256_avalanche.png` | Biểu đồ hiệu ứng thác lũ SHA-256 |

### Ý nghĩa trạng thái

- **PASS:** Kết quả thực tế phù hợp với kết quả kỳ vọng, bao gồm cả việc từ chối dữ liệu không hợp lệ.
- **FAIL:** Kết quả thực tế không phù hợp với kết quả kỳ vọng.
- **SKIP:** Trường hợp kiểm thử không được thực hiện.

### Xem kết quả bằng Terminal

```bash
cat results/experiment_01/summary.csv
```

```bash
cat results/experiment_01/sha256_statistics.csv
```

## 8. Nguồn dữ liệu và tài liệu tham chiếu

- [NIST CAVP - Block Cipher Modes](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/cavp-testing-block-cipher-modes)
- [NIST CAVP - Secure Hashing](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing)
- [RFC 7748 - Elliptic Curves for Security](https://datatracker.ietf.org/doc/html/rfc7748)
- [BIP-340 - Schnorr Signatures](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki)
- [BIP-340 Test Vectors](https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv)
- [FIPS 197 - Advanced Encryption Standard](https://csrc.nist.gov/pubs/fips/197/final)
- [RFC 5869 - HKDF](https://datatracker.ietf.org/doc/html/rfc5869)

Thông tin chi tiết về nguồn dữ liệu được lưu trong `SOURCES.md` và `sources.json`.

## 9. Xử lý lỗi

Nếu gặp lỗi `externally-managed-environment` trên Kali Linux, hãy sử dụng môi trường Python ảo:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Nếu thiếu dữ liệu kiểm thử, kiểm tra kết nối Internet và chạy:

```bash
python run_tests.py --refresh --out results/experiment_03
```

## 10. Giới hạn

- Kết quả chỉ phản ánh phạm vi dữ liệu và các trường hợp đã được kiểm thử.
- Tỷ lệ PASS 100% không đồng nghĩa với thuật toán an toàn tuyệt đối.
- Không sử dụng số lượng PASS để xếp hạng mức độ an toàn giữa các thuật toán.
- Kiểm thử kết hợp không thay thế một giao thức truyền thông hoàn chỉnh có xác thực danh tính.
- Cài đặt Schnorr trong bộ kiểm thử không được thiết kế để bảo vệ dữ liệu thực tế.
- Bộ kiểm thử không thay thế chứng nhận mật mã hoặc đánh giá bảo mật độc lập.
- Không đưa khóa bí mật thực tế, token hoặc thông tin xác thực lên repository.
