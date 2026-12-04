from pathlib import Path
import csv, io, re, shutil, hashlib, json, textwrap
import pymupdf as fitz
from PIL import Image, ImageDraw
from docx import Document
from docx.shared import Cm, Pt
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import RGBColor

B=Path(__file__).resolve().parent
def read(p):
    z=Path(p).read_bytes()
    return z.decode('utf-16' if z.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-8-sig')
def rows(n): return list(csv.DictReader(io.StringIO(read(B/'results'/n))))
def write(n,s): (B/n).write_text(s,encoding='utf-8')
def csvout(n,data,fields=None):
    with (B/n).open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields or list(data[0]));w.writeheader();w.writerows(data)

# Original files remain unchanged. Only reviewed derivatives enter the publication set.
selected=B/'screenshots/selected';additional=B/'screenshots/additional'
selected.mkdir(exist_ok=True);additional.mkdir(exist_ok=True)
files=sorted((B/'screenshots').glob('Screenshot*.png'))
mapping={26:('Evidence_Integrity','E004: hash archive, working copy và hash dump'),4:('ARP_Spoofing','E001: ARP reply bất thường, Duplicate IP'),28:('Memory_PsList','E004: danh sách tiến trình, PID 1828'),29:('Memory_NetScan','E004: bảng kết nối và cổng dịch vụ'),30:('Memory_Malfind_CmdLine','E004: RWX và command line PID 1828'),31:('Prefetch_Timeline','E005: lọc Prefetch kế thừa'),33:('Registry_Persistence','E005: Run key Eraser'),34:('Security_Events','E005: 141 Event ID 4624, không có 4688'),35:('Combined_Timeline','E005: Combined Forensic Timeline 153 sự kiện')}
index=['# Screenshot Index','', 'Ảnh gốc giữ nguyên tại `screenshots/`; bản công bố chỉ gồm `selected/`. Các ảnh còn lại không được stage vì có thể chứa credential. Bản selected chỉ cắt viền VMware/desktop, không sửa nội dung bằng chứng. Thứ tự chụp không được dùng làm thời gian của sự cố.','', '| Ảnh gốc | Bản dùng trong PDF | Nội dung | Trạng thái |','|---|---|---|---|']
for i,p in enumerate(files):
    if i in mapping:
        name,desc=mapping[i];im=Image.open(p)
        box=(415,120,1919,1050) if i==4 else ((415,165,1919,1000) if i in [28,29,30,31,33,34,35] else (465,165,1455,850))
        im.crop(box).save(selected/(name+'.png'))
        index.append(f'| {p.name} | selected/{name}.png | {desc} | Dùng trong PDF; cắt viền |')
    else:
        index.append(f'| {p.name} | Giữ tên gốc | Ảnh phụ theo thứ tự chụp; không dùng làm căn cứ độc lập | Không công bố; chưa kiểm duyệt credential |')
write('Screenshot_Index.md','\n'.join(index)+'\n')
write('screenshots/additional/README.md','Ảnh phụ được giữ nguyên ở thư mục cha screenshots, không xóa hoặc ghi đè. Không công bố các ảnh này do có thể chứa thông tin đăng nhập. Xem ../../Screenshot_Index.md.\n')

coc=rows('Chain_of_Custody.csv')
for part in range(1,5):
    coc.append(dict(EvidenceID='E005',FileName=f'cfreds_2015_data_leakage_pc.E0{part}',Source='https://github.com/dec2609/Lab12',RecordedAt='Not recorded in supplied current-session custody CSV',Handler='student (reported)',OriginalPath='Inherited Lab12 evidence',WorkingPath='Reused Lab12 Autopsy case; no new disk-image working copy',SHA256='E6365E44F1004252171ACB73E6779BE05277CBD57D09D7FEBED22D2463A956A9' if part==1 else '',Action='Historical Lab12: SHA1/NIST and SHA256 before/after verified. Lab2: '+('E01 reverified per supplied practical result.' if part==1 else 'Not rehashed.'),Integrity='Current E01 verified (reported); historical verification inherited' if part==1 else 'NOT REVERIFIED in Lab2; historical verification inherited'))
csvout('results/Chain_of_Custody_Public.csv',coc)

iocs=[]
def indicator(e,t,i,s,ts,c,d): iocs.append(dict(EvidenceID=e,IndicatorType=t,Indicator=i,Source=s,Timestamp=ts,Confidence=c,Description=d))
indicator('E001','Suspicious MAC','de:ad:be:ef:00:01','ARP_Evidence.csv frames 58/59','epoch 1735000001.318001 / 1735000003.318001','High observation; medium attribution','Claims gateway 192.168.1.1; suspected ARP spoofing; attacker IP unknown')
for ip,desc in [('192.168.1.1','Gateway claimed by two MACs'),('192.168.1.50','ARP requester; context only'),('08:00:27:aa:bb:cc','Legitimate gateway MAC per frame 2'),('08:00:27:11:22:33','Requester MAC; context only')]: indicator('E001','Context address',ip,'ARP_Evidence.csv','','High observation; not malicious IOC',desc)
indicator('E002','Cleartext authentication endpoint','intranet.local/login','HTTP_Evidence.csv frame 4','epoch 1782920732.196711','High observation','10.10.10.50 -> 10.10.10.5:80; username admin; password excluded; lab context, not malicious host attribution')
indicator('E003','Phishing domain','www[.]paypalaccountsloginn[.]myddns[.]com','Phishing_Evidence.csv frames 389/627','epoch 1561766579.845084','High','PayPal impersonation; POST login fields over HTTP; credentials excluded')
indicator('E003','Phishing destination IPv4','116.203.71.114','Phishing_Evidence.csv frame 627','epoch 1561766579.845084','High in historical capture','Public destination hosting observed phishing endpoint; not evidence of current ownership or C2')
indicator('E003','Context IPv4','10.6.29.101','Phishing_Evidence.csv frame 627','','High observation; context only','Source client; not attacker attribution')
indicator('E004','Suspicious executable',r'C:\Users\Usuario\Desktop\ALINA_mod.exe','Memory_Alina_CmdLine.txt','2019-09-21 12:07:04 UTC','Medium suspicion','Args: ALINA=...; process name ALINA_CJLXYJ.e; not a recovered executable hash')
indicator('E004','Context PID','1828 (PPID 628)','Memory_PsList.csv','2019-09-21 12:07:04 UTC','High observation','2 threads; 47 handles; PPID not in PsList; PID alone is not reusable malicious IOC')
for pid,proc,vpn in [('1940','explorer.exe','0x3300000'),('1128','SearchFilterHost','0x660000'),('1128','SearchFilterHost','0x620000')]: indicator('E004','Suspicious memory region',f'{proc} PID {pid} VPN {vpn}','Memory_Malfind.csv','','Medium suspicion','Private PAGE_EXECUTE_READWRITE; injection candidate; not attributed to Alina')
indicator('E004','Context IPv4','192.168.56.101','Memory_NetScan.csv','','High observation; context only','Internal host; service ports do not establish C2 or reverse shell')
indicator('E005','Context autorun registry key',r'SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Eraser','E005_Registry_RunKeys.txt','2015-03-25 14:57:31.833406 UTC','High observation; context only',r'"C:\Program Files\Eraser\Eraser.exe" /atRestart; legitimate autorun possible; key LastWrite is not value-specific creation time')
for r in rows('Chain_of_Custody.csv'): indicator(r['EvidenceID'],'Evidence SHA256',r['SHA256'],'Chain_of_Custody.csv','','High; evidence identity only',r['FileName']+'; not a malicious-file verdict')
indicator('E004','Extracted dump SHA256',rows('Alina_Extracted_SHA256.csv')[0]['Hash'],'Alina_Extracted_SHA256.csv','','High; evidence identity only','alina1G.elf; 1,106,339,112 bytes; not executable hash')
indicator('E005','Evidence E01 SHA256','E6365E44F1004252171ACB73E6779BE05277CBD57D09D7FEBED22D2463A956A9','Supplied current-session practical result','','Reported E01 verification','Only E01 reverified in Lab2; E02-E04 not rehashed')
csvout('IOC.csv',iocs)

log=read(B/'logs/commands.log')
confirmed=[]
for line in log.splitlines():
    if line.startswith('PS C:') and any(x in line for x in ['Get-FileHash','tshark -r','vol ', 'Copy-Item']):
        cmd=line.split('> ',1)[-1]
        if cmd not in confirmed:confirmed.append(cmd)
write('Command_Log.md',r'''# Command log – Lab 2

Nhật ký tái dựng từ `logs/commands.log`, kết quả CSV/TXT, screenshot và các lệnh người thực hành xác nhận. Không phải bản transcript liên tục; không gán thời gian chạy chưa được ghi nhận. Transcript gốc giữ local vì có thể chứa credential. Không chạy lại forensic trong phiên viết báo cáo.

## 1. Lệnh có trong transcript đã tiếp nhận

```powershell
'''+ '\n'.join(confirmed)+r'''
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
''')

write('README.md', '''# Lab 2 – Digital Forensics and Incident Response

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
''')
write('.gitignore','''# Local evidence and unreviewed material: never publish
/original/
/working/
/logs/
/screenshots/*.png
/screenshots/additional/
/contact_*.jpg
/checks/
*.elf
*.raw
*.vmem
*.E01
*.E02
*.E03
*.E04
*.e01
*.e02
*.e03
*.e04
*.pcap
*.pcapng
*.zip
*.gz
*.7z
*.evtx
*.hiv
*.dat
*.db
*.sqlite*
*.exe
*.dll
.env*
__pycache__/
~$*
''')

# One content model drives both the fixed-layout PDF and editable DOCX.
P=[]
def page(title): P.append([('h',title)])
def para(s): P[-1].append(('p',s))
def table(head,data): P[-1].append(('t',(head,data)))
def pic(name,caption,height=148): P[-1].append(('i',(name,caption,height)))
page('LAB 2 – ĐIỀU TRA SỰ CỐ TRẠM LÀM VIỆC')
para('Digital Forensics and Incident Response • Báo cáo thực hành • 04/12/2026')
para('1. Tóm tắt điều hành và mục tiêu')
para('Bài thực hành khảo sát bảo toàn chứng cứ, pháp y mạng, bộ nhớ và artifact Windows. Do không có bộ evidence riêng từ giảng viên, các dataset công khai được chọn cho từng nội dung. Chúng độc lập với nhau; không gán chung cho WIN-HR-07 hoặc dựng thành một cuộc tấn công duy nhất.')
para('Quan sát chính: E001 có dấu hiệu giả mạo ARP; E002 và E003 cho thấy nguy cơ lộ thông tin đăng nhập qua HTTP. E004 có tiến trình ALINA nghi vấn và ba vùng nhớ RWX. E005 ghi nhận dấu vết thực thi, autorun và đăng nhập trong Combined Forensic Timeline 153 sự kiện. Chưa đủ bằng chứng xác nhận MITM thành công, C2, reverse shell, tài khoản thật bị chiếm đoạt hoặc exfiltration.')
para('2. Môi trường và nguồn tang vật')
para('Máy phân tích: VMware Workstation, Windows 11 Pro 64-bit, RAM 3 GB, 2 vCPU; máy thật 8 GB RAM. Công cụ thực hành: PowerShell; Wireshark/TShark 4.6.8; Python 3.12.10; Volatility 3 v2.28.2; Autopsy 4.23.1; PECmd; python-registry 1.3.1; 7-Zip. YARA 4.1.0 có trong môi trường nhưng chưa có kết quả quét được cung cấp. Windows trong dump E004 khác Windows của máy phân tích.')
table(['ID','Tang vật / nguồn'],[
['E001','sample_capture.pcap – network-traffic-analysis-wireshark [1]'],['E002','creds.pcap – CTF-training [2]'],['E003','Unit42-pcaps.zip; phân tích PCAP 2-of-5 [3]'],['E004','alina1G.elf.tar.gz – DFRWS EU workshop [4]'],['E005','NIST CFReDS 2015 Data Leakage, E01–E04; kế thừa Lab12 [5]']])
para('Nguồn E005: disk image, case Autopsy và đầu ra PECmd được kế thừa từ bài Lab12 chính thức của nhóm (GitHub: github.com/dec2609/Lab12; thư mục local ../Lab12/). Lab2 bổ sung Registry Run Keys, Security Event Logs, lọc Prefetch và tổng hợp timeline; không thực hiện mới toàn bộ quy trình Lab12.')
para('Báo cáo dựa trên CSV/TXT và ảnh thực hành được bàn giao. Phiên biên soạn trên máy thật không chạy lại VM hoặc các công cụ forensic. Những kết luận chưa xác nhận được ghi rõ bên cạnh từng phát hiện.')

page('3. Toàn vẹn chứng cứ và Chain of Custody')
para('SHA-256 tạo giá trị định danh nội dung để so sánh trước/sau và giữa bản gốc với working copy. Hash khớp hỗ trợ tính toàn vẹn từ mốc đã hash; không tự chứng minh nguồn gốc hay tính hợp pháp. Working copy giúp hạn chế thay đổi bản gốc trong phân tích.')
para('Chain_of_Custody.csv ghi nguồn, đường dẫn, người xử lý, thời điểm và hành động với E001–E004. SHA256.csv lưu các cặp hash giống nhau của bản gốc và working copy: 4/4 PASS theo kết quả bàn giao. RecordedAt mang offset -08:00 của VM; giữ nguyên offset, không xem là giờ Việt Nam. Chưa có nhật ký bàn giao liên tục hoặc chữ ký của mọi bên.')
table(['Tang vật','Kết quả và phạm vi xác minh'],[['E001–E004','SHA256 original = working, 4/4 cặp khớp'],['E004 dump','alina1G.elf: 1.106.339.112 bytes; hash riêng trong Alina_Extracted_SHA256.csv'],['E005 E01','Lab2 xác minh lại theo kết quả thực hành cung cấp'],['E005 E02–E04','Chỉ kế thừa kiểm tra Lab12; chưa hash lại ở Lab2']])
para('E005 kế thừa xác minh SHA1 với NIST và SHA256 trước/sau cho cả bốn phân đoạn từ Lab12. Phiên hiện tại chỉ kiểm tra lại E01; không tạo bản sao disk image mới. Vì vậy không đánh dấu PASS hiện tại cho E02–E04. Bản custody bổ sung giữ rõ hai phạm vi lịch sử/hiện tại và không bịa mốc tiếp nhận.')
para('SHA256 E01: E6365E44F1004252171ACB73E6779BE05277CBD57D09D7FEBED22D2463A956A9')
pic('Evidence_Integrity','Hình 1. Kết quả hash E004 và working copy trong phiên thực hành.',155)
para('Nếu hash thay đổi, cần dừng sử dụng bản bị thay đổi, ghi nhận nguyên nhân và đối chiếu bản gốc/working copy tin cậy. Thay đổi không giải thích được làm giảm độ tin cậy và khả năng bảo vệ chứng cứ trước phản biện; hệ quả pháp lý còn tùy quy trình và bối cảnh, không tự động đồng nghĩa chứng cứ bị bác bỏ.')

page('4. Pháp y mạng: ARP, MITM và HTTP')
para('4.1. E001 – sample_capture.pcap (59 packets)')
para('Frame 1: 192.168.1.50 / 08:00:27:11:22:33 hỏi MAC gateway 192.168.1.1. Frame 2 trả lời bằng 08:00:27:aa:bb:cc. Frame 58–59 lại khai báo cùng IP gateway bằng de:ad:be:ef:00:01; Wireshark báo Duplicate IP Address. Một IP ánh xạ sang hai MAC là dấu hiệu xung đột/giả mạo ARP trong dataset này.')
pic('ARP_Spoofing','Hình 2. ARP reply bất thường và cảnh báo Duplicate IP Address.',185)
para('HTTP GET/response ở frame 8/10 cho thấy lưu lượng HTTP có trong capture. Tuy nhiên, không có bằng chứng trực tiếp rằng HTTP đã đi qua máy giả mạo hoặc bị sửa. Chưa xác định được IP attacker; MAC giả mạo là indicator nghi vấn, không phải bằng chứng về danh tính người tấn công.')
para('4.2. E002 – creds.pcap (7 packets), độc lập với E001')
table(['Thuộc tính','Quan sát'],[['Request','Frame 4; 10.10.10.50 → 10.10.10.5:80'],['Endpoint','POST /login; Host: intranet.local'],['Đăng nhập','Username admin; password plaintext (không công bố)'],['Response / TLS','HTTP 200, Welcome admin; không thấy TLS hoặc Referer']])
para('Credential đã xuất hiện dưới dạng đọc được trong dataset CTF, nên người có quyền quan sát đường truyền HTTP có thể thu thập chúng. Không gộp phiên này với dấu hiệu ARP ở E001. HTTPS bảo vệ nội dung khi chứng thư được xác minh đúng; HSTS buộc trình duyệt dùng HTTPS sau khi có policy, hoặc ngay lần đầu với preload. HSTS không bảo vệ lần truy cập đầu nếu chưa có policy/preload và không ngăn người dùng truy cập một domain phishing khác có HTTPS.')
para('Phòng thủ: bắt buộc HTTPS, HSTS phù hợp, chặn đăng nhập HTTP; bật Dynamic ARP Inspection/DHCP snooping tại switch nếu hỗ trợ và theo dõi thay đổi ánh xạ IP–MAC. Không bỏ qua cảnh báo chứng thư.')

page('5. Phishing Analysis – E003')
para('Nguồn Unit 42: Wireshark-tutorial-extracting-objects-from-a-pcap-2-of-5.pcap, 1.349 packets. Phishing_Evidence.csv ghi hai POST frame 389 và 627. Frame 389 đến /auth/verifychallenge, response 404; frame 627 là phiên đăng nhập giả PayPal, response 200, TCP stream 20.')
table(['Thuộc tính','Bằng chứng quan sát'],[['Nguồn → đích','10.6.29.101 → 116.203.71.114:80'],['Host (defang)','www[.]paypalaccountsloginn[.]myddns[.]com'],['POST frame 627','/webapps/b68f0/webscr?cmd=_login-run&dispatch=…'],['Form / Referer','login_email và login_password plaintext; Referer cùng domain giả'],['Nội dung','HTML có tiêu đề đăng nhập PayPal; không có TLS trong POST này']])
para('Domain dùng chuỗi “paypalaccountsloginn” và hậu tố myddns.com để gây nhầm lẫn thương hiệu, không phải domain đăng nhập chính thức của PayPal. Referer cùng domain giúp liên kết trang chứa form với nơi nhận POST; bản thân Referer không chứng minh trang hợp pháp. HTML có thương hiệu/tiêu đề PayPal cũng không chứng minh quyền sở hữu.')
para('Khác tình huống minh họa của đề, đích 116.203.71.114 là IP public, không phải IP nội bộ. Điều này được giữ nguyên theo evidence. HTTP 200 chỉ xác nhận server phản hồi; không chứng minh một tài khoản PayPal thật đã bị chiếm đoạt. Thông tin đăng nhập đầy đủ không được đưa vào PDF, IOC hoặc ảnh công bố; bảng trên thay cho screenshot có dữ liệu nhạy cảm.')
para('Đánh giá tác động: các trường đăng nhập đã có thể đọc trực tiếp trong lưu lượng HTTP. Nếu là credential thật, rủi ro gồm chiếm tài khoản và dùng lại mật khẩu tại dịch vụ khác. Dataset hiện có không đủ để định lượng thiệt hại, xác nhận giao dịch trái phép hay phân biệt credential thật với dữ liệu thử nghiệm.')
para('Cảnh báo an toàn người dùng (nội dung đề xuất, chưa gửi)')
para('Bộ phận IT khuyến cáo không đăng nhập qua liên kết tự nhận là PayPal trong email/tin nhắn. Kiểm tra chính xác domain trước khi nhập thông tin; mở ứng dụng hoặc địa chỉ đã lưu tin cậy. Nếu đã nhập thông tin vào trang đáng ngờ, đổi mật khẩu từ thiết bị tin cậy, thu hồi phiên đăng nhập, bật MFA và báo IT qua kênh nội bộ. Không gửi lại mật khẩu trong yêu cầu hỗ trợ.')
para('Khắc phục: chặn domain giả và rà soát DNS/proxy theo IOC lịch sử; kiểm tra endpoint từng truy cập, thu hồi credential có nguy cơ lộ. Domain/IP trong PCAP năm 2019 là chỉ dấu lịch sử, cần xác minh ngữ cảnh trước khi áp dụng chặn lâu dài. HTTPS không tự làm một website giả trở nên đáng tin cậy.')

page('6. Memory Forensics – E004')
para('6.1. Nhận dạng hệ thống và tiến trình')
para('Memory_Info.txt xác định Windows 7 SP1 x86, build 7601.17514, memory layer Elf64Layer; SystemTime 2019-09-21 12:07:14 UTC. Elf64Layer mô tả container/layer, không có nghĩa hệ điều hành khách là x64. Archive SHA256: 4B275C6452BD170FE4612A6A30051B5D460EB522466479E66A3ACE4971A163E6.')
para('PsList có ALINA_CJLXYJ.e, PID 1828, PPID 628, 2 threads và 47 handles; CreateTime 12:07:04 UTC, khoảng 10 giây trước SystemTime. Tên ImageFileName bị giới hạn độ dài. PPID 628 không có trong PsList hiện tại; chưa thể kết luận tiến trình cha bị ẩn vì có thể đã kết thúc hoặc do giới hạn nguồn quan sát.')
pic('Memory_PsList','Hình 3. PsList ghi nhận ALINA_CJLXYJ.e, PID 1828.',155)
para('6.2. Kết nối mạng và câu hỏi C2 / reverse shell')
para('NetScan thấy địa chỉ nội bộ 192.168.56.101 và các cổng dịch vụ 135, 139, 445, 5355, 5357. Không ghi nhận kết nối C2 rõ ràng gắn với PID 1828. Các cổng LISTENING hoặc địa chỉ 0.0.0.0 không tự chứng minh kết nối điều khiển từ xa.')
pic('Memory_NetScan','Hình 4. NetScan: bảng endpoint và cổng dịch vụ của E004.',155)
para('Reverse shell thường cần đối chiếu tiến trình/command line với socket kết nối ra ngoài và hoạt động shell. Ở đây chưa đủ bằng chứng. E004 độc lập với các PCAP nên không thể tương quan C2 bằng cách gán IP giữa các dataset.')

page('6. Memory Forensics (tiếp) và IOC')
para('6.3. Command line và vùng nhớ khả nghi')
para(r'CmdLine của PID 1828: ALINA=C:\Users\Usuario\Desktop\ALINA_mod.exe. Đây là chuỗi tham số quan sát được, chưa phải kết quả xác minh đường dẫn image hoặc chữ ký của file thực thi. Tên và ngữ cảnh dataset làm tiến trình đáng điều tra thêm, nhưng không thay thế phân tích hành vi.')
table(['PID / process','Start VPN','Thuộc tính'],[['1940 / explorer.exe','0x3300000','Private, PAGE_EXECUTE_READWRITE'],['1128 / SearchFilterHost','0x660000','Private, PAGE_EXECUTE_READWRITE'],['1128 / SearchFilterHost','0x620000','Private, PAGE_EXECUTE_READWRITE']])
pic('Memory_Malfind_CmdLine','Hình 5. Malfind và CmdLine: ba vùng RWX, tham số của PID 1828.',195)
para('RWX trong vùng nhớ private là dấu hiệu cần kiểm tra code injection; ứng dụng hợp pháp cũng có thể sinh mã động. Malfind không chứng minh mã độc trong mọi vùng, và các vùng này thuộc PID 1940/1128, không phải PID 1828. Chưa có bằng chứng quy trách nhiệm injection cho Alina. Không dựng thêm C2 IP hoặc reverse shell.')
para('7. IOC và mức độ tin cậy')
table(['Phân loại','Ví dụ / cách sử dụng'],[['IOC phishing lịch sử','Domain giả PayPal, 116.203.71.114; confidence cao trong E003'],['Indicator nghi vấn','MAC de:ad:be:ef:00:01; ALINA_mod.exe; ba vùng RWX'],['Bối cảnh / định danh','IP nội bộ, PID, gateway, hash tang vật; không mặc định độc hại'],['Autorun hợp pháp có thể có','Run key Eraser /atRestart; không coi Eraser là malware']])
para('IOC.csv ghi EvidenceID, loại, giá trị, nguồn, thời gian, confidence và mô tả để tránh dùng sai phạm vi. Hash archive/dump chỉ nhận dạng tang vật, không phải hash executable mã độc. Các chỉ dấu được giữ theo từng dataset; không hình thành một chuỗi tấn công chung.')

page('8. Timeline Forensics – E005')
para('8.1. Nguồn Prefetch và phần bổ sung của Lab2')
para('Disk image E01–E04, case Autopsy và kết quả PECmd lấy từ Lab12 của nhóm [5]. E005_Focused_Timeline.csv của Lab2 có 11 bản ghi; ví dụ dưới đây đã đối chiếu cột RunTime, ExecutableName và SourceFilename. Múi giờ Prefetch chưa được xác minh. Đây là thứ tự trong tập đã lọc, không phải toàn bộ lịch sử máy.')
table(['Ngày 25/03/2015','Executable / ý nghĩa giới hạn'],[['14:41:03','OUTLOOK.EXE – thực thi ứng dụng thư'],['14:50:14','Eraser 6.2.0.2962.EXE – installer'],['15:13:30 / 15:15:50','ERASER.EXE / CCLEANER64.EXE'],['15:18:29 / 15:18:37','UNINST.EXE, AU_.EXE / SCHTASKS.EXE'],['15:21:31 / 15:24:48','GOOGLEDRIVESYNC.EXE / WINWORD.EXE']])
pic('Prefetch_Timeline','Hình 6. Prefetch đã lọc, bổ sung trong Lab2 từ kết quả PECmd cũ.',142)
para('8.2. Registry Run key')
para(r'Autopsy trích xuất SOFTWARE, SYSTEM và NTUSER.DAT. python-registry ghi nhận SOFTWARE\Microsoft\Windows\CurrentVersion\Run, value Eraser, data: "C:\Program Files\Eraser\Eraser.exe" /atRestart. LastWrite key: 2015-03-25 14:57:31.833406 UTC. Đây là dấu vết tự khởi chạy, không xác nhận Eraser độc hại; LastWrite không chứng minh thời điểm tạo riêng value này.')
pic('Registry_Persistence','Hình 7. Run key Eraser và LastWrite UTC trong kết quả Registry.',142)
para('Đường dẫn đầy đủ và tên Prefetch .pf lưu trong E005_Focused_Timeline.csv. Một số PathValidated=False được giữ nguyên; không đổi thành đường dẫn đã xác thực. Dấu vết chạy công cụ xóa/dọn dẹp chưa chứng minh file nào đã bị xóa.')

page('8. Timeline (tiếp), khuyến nghị và kết luận')
para('Security.evtx được trích bằng Autopsy và đọc bằng Get-WinEvent: 141 Event ID 4624, không có 4688 trong kết quả được cung cấp. 4624 ghi đăng nhập thành công, chưa đủ xác định bất thường nếu chưa xét account, logon type và nguồn. Không thấy 4688 không chứng minh chưa có thực thi; Prefetch là nguồn bổ sung.')
pic('Security_Events','Hình 8. Security: 141 sự kiện 4624, không tìm thấy 4688.',110)
para('Combined Forensic Timeline gồm 141 Security + 11 Prefetch + 1 Registry = 153 sự kiện. Autopsy Timeline khó chọn khoảng lịch sử trên VM ít RAM nên PowerShell được dùng để tổng hợp; không gọi đây là Super Timeline tự động. Security/Registry là UTC, Prefetch chưa rõ múi giờ; thứ tự giữa các nguồn chỉ tham khảo, không suy ra nhân quả.')
pic('Combined_Timeline','Hình 9. Combined Forensic Timeline: 153 sự kiện từ ba nguồn.',110)
para('Chưa dựng được chuỗi initial access → execution → C2 → exfiltration. GoogleDriveSync chỉ cho thấy dấu vết thực thi, không chứng minh tải dữ liệu ra ngoài. Khuyến nghị ưu tiên: bảo toàn bản gốc và custody; cô lập máy nghi vấn sau khi thu dữ liệu volatile phù hợp; xử lý credential lộ, MFA; theo dõi ARP và DNS/proxy; bật audit process creation để bổ sung 4688, tập trung log và chuẩn hóa múi giờ.')
para('Kết luận: bài lab ghi nhận được dấu hiệu ARP bất thường, HTTP/phishing plaintext, tiến trình và vùng nhớ nghi vấn, cùng timeline đa nguồn. Kết luận dừng ở phạm vi evidence; hạn chế E005 hashing, môi trường khác đề, thiếu C2 và timestamp chưa đồng nhất được công bố rõ.')
P[-1].append(('r','Tài liệu tham khảo / nguồn dataset: [1] https://github.com/animeshthube/network-traffic-analysis-wireshark ; [2] https://github.com/joshbrunty/CTF-training ; [3] https://github.com/PaloAltoNetworks/Unit42-Wireshark-tutorials ; [4] https://webdiis.unizar.es/~ricardo/dfrws-eu-25-workshop/ ; [5] GitHub Lab12 của nhóm: https://github.com/dec2609/Lab12 (NIST CFReDS, case Autopsy, PECmd). Đề bài: Lab2 (4).pdf, mục 4–6.'))

# Student information is supplied by the student, never inferred from an account name.
student=json.loads((B/'student_info.json').read_text(encoding='utf-8-sig'))
P[0].insert(2,('m', [('Họ và tên',student['name']),('MSSV',student['student_id']),('Môn học',student['course']),('Lớp',student['class'])]))
# Put recommendations and evidence limits on separate, clearly labelled paragraphs.
for blocks in P:
    for i,(kind,value) in enumerate(blocks):
        if kind=='p' and value.startswith('Chưa dựng được chuỗi initial access'):
            limit,recommendation=value.split(' Khuyến nghị ưu tiên: ',1)
            blocks[i:i+1]=[('p','Giới hạn kết luận: '+limit),('p','Khuyến nghị ưu tiên: '+recommendation)]
            break

fonts={False:fitz.Font(fontfile='C:/Windows/Fonts/times.ttf'),True:fitz.Font(fontfile='C:/Windows/Fonts/timesbd.ttf')}
pdf=fitz.open();doc=Document();sec=doc.sections[0]
sec.page_width=Cm(21);sec.page_height=Cm(29.7)
sec.top_margin=sec.bottom_margin=sec.left_margin=sec.right_margin=Cm(2)
style=doc.styles['Normal'];style.font.name='Times New Roman';style.font.size=Pt(13)
style.paragraph_format.line_spacing=1.15;style.paragraph_format.space_after=Pt(5)
style.paragraph_format.alignment=WD_ALIGN_PARAGRAPH.JUSTIFY
for n in ['Title','Heading 1','Heading 2']:
    doc.styles[n].font.name='Times New Roman';doc.styles[n].font.bold=True
    doc.styles[n].font.color.rgb=RGBColor(0,0,0)
    doc.styles[n].font.size=Pt(15 if n in ['Title','Heading 1'] else 13)
    doc.styles[n].paragraph_format.space_before=Pt(0)
    doc.styles[n].paragraph_format.space_after=Pt(6)
    doc.styles[n].paragraph_format.alignment=WD_ALIGN_PARAGRAPH.LEFT
def border(paragraph):
    pr=paragraph._p.get_or_add_pPr();borders=OxmlElement('w:pBdr');bottom=OxmlElement('w:bottom')
    for key,value in [('val','single'),('sz','5'),('space','3'),('color','777777')]:bottom.set(qn('w:'+key),value)
    borders.append(bottom);pr.append(borders)
header=sec.header.paragraphs[0];header.text='LAB 2  |  DIGITAL FORENSICS AND INCIDENT RESPONSE'
for run in header.runs:run.font.name='Times New Roman';run.font.size=Pt(9)
border(header)
footer=sec.footer.paragraphs[0];footer.alignment=WD_ALIGN_PARAGRAPH.CENTER
field=OxmlElement('w:fldSimple');field.set(qn('w:instr'),'PAGE');footer._p.append(field)

def wrap(s,font,size,width):
    out=[]
    for raw in s.split('\n'):
        line=''
        for word in raw.split():
            test=(line+' '+word).strip()
            if font.text_length(test,fontsize=size)>width and line:out.append(line);line=word
            else:line=test
            while font.text_length(line,fontsize=size)>width:
                k=len(line)-1
                while font.text_length(line[:k],fontsize=size)>width:k-=1
                out.append(line[:k]);line=line[k:]
        out.append(line)
    return out

maxys=[];figure=0;toc=[]
for no,blocks in enumerate(P,1):
    pg=pdf.new_page(width=595.276,height=841.89);y=56.7
    pg.insert_font(fontname='TNR',fontfile='C:/Windows/Fonts/times.ttf')
    pg.insert_font(fontname='TNRB',fontfile='C:/Windows/Fonts/timesbd.ttf')
    pg.insert_text((56.7,35),'LAB 2  |  DIGITAL FORENSICS AND INCIDENT RESPONSE',fontname='TNR',fontsize=8.5,color=(.3,.3,.3))
    pg.draw_line((56.7,43),(538.5,43),color=(.5,.5,.5),width=.5)
    if no>1:doc.add_page_break()
    def text(s,size=13,bold=False,justify=True,after=6):
        global y
        f=fonts[bold];lines=wrap(s,f,size,481.8)
        for k,line in enumerate(lines):
            baseline=y+size
            if justify and k<len(lines)-1 and ' ' in line:
                parts=line.split(' ');gap=(481.8-sum(f.text_length(w,fontsize=size) for w in parts))/(len(parts)-1);x=56.7
                for word in parts:pg.insert_text((x,baseline),word,fontname='TNRB' if bold else 'TNR',fontsize=size);x+=f.text_length(word,fontsize=size)+gap
            else:pg.insert_text((56.7,baseline),line,fontname='TNRB' if bold else 'TNR',fontsize=size)
            y+=size*1.15
        y+=after
    for kind,value in blocks:
        if kind=='h':
            text(value,15,True,False,10)
            pg.draw_line((56.7,y-5),(538.5,y-5),color=(.35,.35,.35),width=.65)
            p=doc.add_paragraph(value,style='Heading 1');border(p);toc.append([1,value,no])
        elif kind in ['p','r']:
            bold=bool(re.match(r'^\d+\.',value)) and len(value)<100
            text(value,9.5 if kind=='r' else 13,bold,kind!='r' and not bold,5)
            p=doc.add_paragraph(value,style='Heading 2' if bold else 'Normal')
            if bold:
                for run in p.runs:run.bold=True
                pg.draw_line((56.7,y-2),(538.5,y-2),color=(.75,.75,.75),width=.35)
                y+=3;toc.append([2,value,no]);border(p)
            if kind=='r':
                for run in p.runs:run.font.size=Pt(9.5)
        elif kind=='m':
            mt=doc.add_table(rows=0,cols=2);mt.style='Table Grid'
            for label,value in value:
                h=23;x=56.7
                for j,s in enumerate([label,value]):
                    w=120 if j==0 else 361.8
                    pg.draw_rect(fitz.Rect(x,y,x+w,y+h),color=(.55,.55,.55),fill=(.95,.95,.95) if j==0 else None,width=.4)
                    pg.insert_text((x+6,y+16),s,fontname='TNRB' if j==0 else 'TNR',fontsize=13);x+=w
                cells=mt.add_row().cells
                for j,s in enumerate([label,value]):
                    cells[j].text=s
                    for p in cells[j].paragraphs:
                        p.paragraph_format.space_after=Pt(2)
                        for r in p.runs:r.bold=j==0
                y+=h
            y+=8
        elif kind=='t':
            head,data=value;data=[head]+data;tw=481.8;cw=[tw*.26,tw*.74] if len(head)==2 else [tw*.38,tw*.24,tw*.38]
            tabledoc=doc.add_table(rows=0,cols=len(head));tabledoc.style='Table Grid'
            for ri,row in enumerate(data):
                wrapped=[wrap(str(s),fonts[ri==0],10.5,cw[j]-8) for j,s in enumerate(row)];height=max(len(z) for z in wrapped)*12.1+8;x=56.7
                cells=tabledoc.add_row().cells
                for j,s in enumerate(row):
                    pg.draw_rect(fitz.Rect(x,y,x+cw[j],y+height),color=(.35,.35,.35),fill=(.94,.94,.94) if ri==0 else None,width=.4)
                    for k,line in enumerate(wrapped[j]):pg.insert_text((x+4,y+13+k*12.1),line,fontname='TNRB' if ri==0 else 'TNR',fontsize=10.5)
                    x+=cw[j];cells[j].text=str(s)
                    for p in cells[j].paragraphs:
                        p.paragraph_format.space_after=Pt(1);p.paragraph_format.line_spacing=1
                        for run in p.runs:run.font.size=Pt(10.5);run.bold=ri==0
                y+=height
            y+=7
        elif kind=='i':
            name,cap,h=value;path=selected/(name+'.png')
            pg.insert_image(fitz.Rect(56.7,y,538.5,y+h),filename=str(path),keep_proportion=True);y+=h+3
            text(cap,10,False,False,6)
            p=doc.add_paragraph();p.alignment=WD_ALIGN_PARAGRAPH.CENTER;p.add_run().add_picture(str(path),height=Pt(h))
            p=doc.add_paragraph(cap);p.alignment=WD_ALIGN_PARAGRAPH.CENTER
            for run in p.runs:run.font.size=Pt(10)
    pg.draw_line((56.7,798),(538.5,798),color=(.6,.6,.6),width=.4)
    pg.insert_text((280,813),f'{no} / 8',fontname='TNR',fontsize=10)
    maxys.append(round(y,1))
    if y>790: raise RuntimeError(f'Page {no} overflow: y={y}')
pdf.set_metadata({'title':'Lab 2 – Digital Forensics and Incident Response','subject':'Independent public datasets; evidence-based practical report','keywords':'DFIR, Lab2, ARP, phishing, Volatility, timeline'})
pdf.set_toc(toc)
pdf.save(B/'Lab2_Writeup.pdf',garbage=4,deflate=True);doc.save(B/'Lab2_Writeup.docx')
print(json.dumps({'pages':len(P),'screenshots':len(mapping),'page_bottoms':maxys},ensure_ascii=False))
