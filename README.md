# Lab 2 – Digital Forensics and Incident Response

[Báo cáo PDF](Lab2_Writeup.pdf) · [DOCX chỉnh sửa](Lab2_Writeup.docx) · [IOC](IOC.csv) · [Command log](Command_Log.md) · [Screenshot index](Screenshot_Index.md)

Thực hành trên VMware Windows 11 Pro x64, 3 GB RAM, 2 vCPU; PowerShell, Wireshark/TShark 4.6.8, Python 3.12.10, Volatility 3 v2.28.2, Autopsy 4.23.1, PECmd, python-registry 1.3.1, YARA 4.1.0 và 7-Zip. YARA thuộc bộ công cụ, chưa có kết quả quét được cung cấp.

## Nguồn và phạm vi

- E001: [network-traffic-analysis-wireshark](https://github.com/animeshthube/network-traffic-analysis-wireshark), sample_capture.pcap.
- E002: [CTF-training](https://github.com/joshbrunty/CTF-training), creds.pcap.
- E003: [Unit42-Wireshark-tutorials](https://github.com/PaloAltoNetworks/Unit42-Wireshark-tutorials), PCAP 2-of-5.
- E004: [DFRWS EU workshop](https://webdiis.unizar.es/~ricardo/dfrws-eu-25-workshop/), alina1G.elf.tar.gz.
- E005: NIST CFReDS 2015 Data Leakage, kế thừa disk image E01–E04, case Autopsy và kết quả PECmd từ [GitHub Lab12 của nhóm](https://github.com/dec2609/Lab12). Tại máy làm bài, thư mục tương đối là `../Lab12/`; trong repo Lab2 độc lập, sử dụng link GitHub trên. Registry Run Keys, Security Event Logs, lọc Prefetch và tổng hợp 153 sự kiện là phần phân tích bổ sung của Lab2.

Các dataset độc lập, không gán cho cùng nạn nhân WIN-HR-07. Đề gốc là Lab2 (4).pdf được cung cấp ngoài repo. Báo cáo bám các mục 4.1–4.5 và deliverables mục 5; đây là kết quả thực nghiệm có giới hạn, không khẳng định đã đáp ứng các mục thiếu bằng chứng.

## Kết quả và giới hạn

E001 có ARP reply mạo danh gateway; chưa chứng minh HTTP bị chuyển tiếp qua attacker. E002 truyền đăng nhập HTTP plaintext. E003 có POST đến domain giả PayPal; không công bố mật khẩu/email đầy đủ. E004 có PID 1828 nghi vấn và 3 vùng RWX, chưa xác nhận C2/reverse shell hoặc injection do Alina. E005 có 141 Event ID 4624, 11 Prefetch đã lọc và 1 Registry event = 153 sự kiện; không có 4688. Không suy ra exfiltration từ GoogleDriveSync.

E001–E004: SHA256 bản gốc/working copy khớp trong kết quả đã tiếp nhận. E005: xác minh SHA1/NIST và SHA256 trước/sau bốn phân đoạn được kế thừa từ Lab12; phiên Lab2 chỉ xác minh lại E01, không tạo disk-image working copy mới. E02–E04 không được đánh dấu PASS hiện tại. Bản custody gốc giữ nguyên; `results/Chain_of_Custody_Public.csv` bổ sung trạng thái E005 mà không bịa thời gian tiếp nhận. Trường RecordedAt của custody gốc mang offset -08:00 của VM, không phải giờ Việt Nam.

Registry/Security trong Combined Forensic Timeline là UTC; múi giờ Prefetch chưa xác minh nên không khẳng định thứ tự nhân quả giữa các nguồn. LastWrite của Run key là thời điểm sửa key, không phải thời điểm tạo riêng value Eraser. Đây không phải Super Timeline tự động bằng Autopsy/Plaso. Chưa chứng minh đăng nhập bất thường, initial access, C2 hay lượng dữ liệu thất thoát.

## Cấu trúc công bố

`Lab2_Writeup.pdf`, `Lab2_Writeup.docx`, `IOC.csv`, `Command_Log.md`, `Screenshot_Index.md`, `results/` (CSV/TXT đã rà soát), `screenshots/selected/` (9 ảnh cắt viền), `build_deliverables.py`.

Raw evidence, archive, PCAP, memory/disk image, hive, database/cache, transcript và screenshot chưa kiểm duyệt giữ local và bị loại bởi .gitignore. Không có credential đầy đủ trong bộ công bố. Original screenshot không bị xóa hoặc ghi đè. Script dựng báo cáo cần toàn bộ dữ liệu local; bản clone công bố dùng để đọc và sửa DOCX, không chứa raw evidence để tái chạy forensic.
