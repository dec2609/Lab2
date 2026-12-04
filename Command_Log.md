# Command log – Lab 2

Nhật ký tái dựng từ `logs/commands.log`, kết quả CSV/TXT, screenshot và các lệnh người thực hành xác nhận. Không phải bản transcript liên tục; không gán thời gian chạy chưa được ghi nhận. Transcript gốc giữ local vì có thể chứa credential. Không chạy lại forensic trong phiên viết báo cáo.

## 1. Lệnh có trong transcript đã tiếp nhận

```powershell
Get-FileHash C:\Lab2\original\sample_capture.pcap -Algorithm SHA256 | Format-List
Copy-Item C:\Lab2\original\sample_capture.pcap C:\Lab2\working\
$original = Get-FileHash C:\Lab2\original\sample_capture.pcap -Algorithm SHA256
& $tshark -r C:\Lab2\working\sample_capture.pcap -q -z io,phs
& $tshark -r C:\Lab2\working\sample_capture.pcap -Y "arp"
& $tshark -r C:\Lab2\working\sample_capture.pcap -Y 'http.request.method == "POST"'
& $tshark -r C:\Lab2\working\sample_capture.pcap -Y "arp" -T fields -E header=y -E separator=, -E quote=d -e frame.number -e frame.time_epoch -e eth.src -e eth.dst -e arp.opcode -e arp.src.proto_ipv4 -e arp.src.hw_mac -e arp.dst.proto_ipv4 | Set-Content C:\Lab2\results\ARP_Evidence.csv
& $tshark -r C:\Lab2\working\sample_capture.pcap -Y "arp" -T fields -E "header=y" -E "separator=," -E "quote=d" -e frame.number -e frame.time_epoch -e eth.src -e eth.dst -e arp.opcode -e arp.src.proto_ipv4 -e arp.src.hw_mac -e arp.dst.proto_ipv4 | Set-Content C:\Lab2\results\ARP_Evidence.csv
$original2 = Get-FileHash C:\Lab2\original\creds.pcap -Algorithm SHA256
& $tshark -r C:\Lab2\working\creds.pcap -Y 'http.request' -T fields -E "header=y" -E "separator=," -E "quote=d" -e frame.number -e frame.time_epoch -e ip.src -e ip.dst -e tcp.dstport -e http.request.method -e http.host -e http.request.uri -e http.referer -e http.content_type | Set-Content C:\Lab2\results\HTTP_Evidence.csv
$zipHash = Get-FileHash C:\Lab2\original\Unit42-pcaps.zip -Algorithm SHA256
$original3 = Get-FileHash C:\Lab2\original\Unit42-pcaps.zip -Algorithm SHA256
$pcapHash = Get-ChildItem C:\Lab2\working\Unit42_Extracted -Recurse -Filter "*.pcap" | Get-FileHash -Algorithm SHA256
vol -q -f $mem4 windows.pslist.PsList |
vol -q -f $mem4 -r csv windows.pslist.PsList |
vol -q -f $mem4 windows.netscan.NetScan |
vol -q -f $mem4 -r csv windows.netscan.NetScan |
vol -q -f $mem4 windows.malware.malfind.Malfind |
vol -q -f $mem4 -r csv windows.malware.malfind.Malfind |
vol -q -f $mem4 windows.cmdline.CmdLine --pid 1828 |
```

## 2. Volatility – người thực hành xác nhận, đầu ra tương ứng trong results

`$mem4` là đường dẫn working dump `alina1G.elf`; không phải archive.

```powershell
vol -f $mem4 windows.info.Info
vol -q -f $mem4 windows.pslist.PsList
vol -q -f $mem4 windows.netscan.NetScan
vol -q -f $mem4 windows.malware.malfind.Malfind
vol -q -f $mem4 windows.cmdline.CmdLine --pid 1828
```

## 3. Các thao tác đã xác nhận; cú pháp minh họa để tái lập

Các biến và tên đích dưới đây là mẫu; không trình bày như nguyên văn transcript hoặc lệnh đã chạy trong phiên biên soạn.

```powershell
Invoke-WebRequest -Uri $datasetUrl -OutFile $original
Get-FileHash -LiteralPath $original -Algorithm SHA256
Copy-Item -LiteralPath $original -Destination $working
Get-FileHash -LiteralPath $working -Algorithm SHA256
tar -xzf $archive -C $extractDirectory
$events = Get-WinEvent -FilterHashtable @{Path=$evtx; Id=4624,4688}
$events | Group-Object Id
$events | Select-Object TimeCreated,Id,RecordId,MachineName,Message | Export-Csv $csv -NoTypeInformation
```

Trong GUI Wireshark: lọc `arp`, `http`, `http.request.method == "POST"`, `tls`; kiểm tra Expert Information (Duplicate IP), Follow TCP Stream và response. E003: stream 20, frame 627; không công bố nội dung credential.

Autopsy: tái sử dụng case Lab12; trích xuất SOFTWARE, SYSTEM, NTUSER.DAT và Security.evtx. python-registry đọc hive offline, mở Microsoft\Windows\CurrentVersion\Run và ghi LastWrite cùng tên/data của value. Không có script Registry gốc trong bộ file tiếp nhận, vì vậy không khẳng định cú pháp Python cụ thể đã chạy.

PowerShell tổng hợp: 141 bản ghi Security (UTC) + 11 Prefetch đã lọc (múi giờ chưa xác minh) + 1 Registry (UTC), sắp xếp trường Time và Export-Csv thành E005_Combined_Timeline.csv. Đây là Combined Forensic Timeline thủ công, không phải Autopsy/Plaso super timeline. Không tái chạy hoặc chuẩn hóa ngầm múi giờ khi biên soạn.

PECmd và disk image/case Autopsy là kết quả kế thừa từ bài nhóm: https://github.com/dec2609/Lab12 (Results/Prefetch và scripts/run-pecmd.ps1). Không ghi các thao tác cũ như thao tác mới của Lab2.

## 4. Biên soạn deliverables trên máy thật

Chạy `python build_deliverables.py` để tạo PDF/DOCX, IOC, index và bản custody bổ sung từ kết quả hiện có. Dùng python-docx, PyMuPDF và Times New Roman có sẵn; không chạy lại công cụ forensic. Bản PDF được xuất trực tiếp để cố định 8 trang; DOCX là bản chỉnh sửa, có thể phân trang khác khi mở bằng Word.
