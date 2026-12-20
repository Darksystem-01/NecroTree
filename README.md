# NecroTree

NecroTree — ruxsat berilgan HTB/CTF yoki o‘zingiz boshqaradigan Active Directory labida bitta hostni tekshiruvchi Python orkestratori. U yangi eksploit yozmaydi: tizimda o‘rnatilgan Nmap, LDAP, Samba, Impacket, BloodHound.py va Evil-WinRM utilitalarini tartibli chaqiradi.

## Tez boshlash

```bash
necro                 # interaktiv terminal menyusi
necro tui             # xuddi shu menyu
necro doctor
necro run 10.10.10.10 -d corp.local -u alice --dc-host dc01.corp.local
```

Menyudan guided AD run, tool’lar holati, so‘nggi run summary’si, BloodHound CE va Evil-WinRM’ni tanlaysiz. `necro run ...` kabi argumentli usul ham to‘liq saqlangan.

Ish boshlanishida ruxsat borligini tasdiqlash so‘raladi. Domen paroli yashirin terminal promptida olinadi; password faylga yoki hisobotga yozilmaydi. To‘liq natija vaqt belgili `runs/` ichiga tushadi.

Ish boshida natija papkasi uchun nom so‘raladi. Masalan `Cicada-DC` kiritsangiz, natijalar `runs/<vaqt>_Cicada-DC_<target>/` ichiga yoziladi. `--name Cicada-DC` bilan savolni oldindan berilgan nomga almashtirish mumkin. Hech qachon Downloads yoki home root’iga yozmaydi.

Kerakli holatga qarab:

```bash
# 12 ta qo‘shimcha AD bilan bog‘liq UDP portini ham ko‘rish
necro run 10.10.10.10 -d corp.local -u alice --udp

# Barcha TCP portlari (1–65535); odatdagi AD port ro‘yxatidan ancha uzoq davom etishi mumkin
necro run 10.10.10.10 -d corp.local -u alice --all-ports

# Maxsus bo‘lmagan SMB share’larni tasdiqlash promptisiz runs/<nom>/shares/ ichiga yig‘ish
necro run 10.10.10.10 -d corp.local -u alice --download-shares

# Kerberoast/AS-REP auditini yoki BloodHound collection’ni alohida o‘tkazib yuborish
necro run 10.10.10.10 -d corp.local -u alice --no-roast
necro run 10.10.10.10 -d corp.local -u alice --no-bloodhound

# BloodHound CE’ni ishga tushirish/to‘xtatish
necro bloodhound start
necro bloodhound stop

# ZIP’ni qo‘lda import qilish uchun `necro run` yetarli. Avtomatik ingest:
necro run 10.10.10.10 -d corp.local -u alice \
  --upload-url http://127.0.0.1:8080 --bh-username admin

# Foydalanuvchi tanlovi bilan interaktiv WinRM
necro shell 10.10.10.10 -u 'CORP\alice' -P 5985
```

`--upload-url` bo‘lmasa, collector ZIP yo‘lini va BloodHound CE’dagi qo‘lda import joyini chiqaradi. Localhost URL berilsa, uploaddan oldin `bloodhound-cli up` ishga tushadi va listener kutadi; remote CE’ni avtomatik start qilishga urinmaydi. API login terminalda yashirin so‘raladi. O‘z-o‘zidan hech qachon shell ochilmaydi; `shell` alohida, aniq buyruq.

## Guided terminal menyusi

Argumentlarni yodlash shart emas: `necro` yoki `necro tui` deb ishga tushirib, **1 — Guided AD enumeration** ni tanlang. Menyu target, domen, username, to‘liq TCP scan, UDP, share yig‘imi, Kerberos audit va BloodHound savollarini birma-bir so‘raydi. Run nomi va scope tasdig‘i ham ish davomida so‘raladi. Shell alohida tanlanadi.

## Nimani yig‘adi

- 34 TCP portda Nmap `-sV -sC` tekshiruvi; `--udp` bilan 12 UDP port.
- Anonim LDAP RootDSE, user/group/computer, OU/GPO/trust, password-policy hamda configuration partition’dagi PKI/CA obyektlari (server ruxsatiga qarab); credential bilan gMSA, delegation, `adminCount=1` va LAPS parol atributi o‘rnatilgan kompyuterlar ham aniqlanadi. LAPS tekshiruvi faqat kompyuter nomlarini oladi, parol atributi qiymatini so‘ramaydi.
- Anonim SMB share, RPC endpoint mapping/domain info, user va group tekshiruvi; `enum4linux-ng`.
- Ochiq DNS’da SOA, reverse, LDAP/Kerberos SRV; HTTP/WinRM javob sarlavhalari; TLS sertifikat/handshake ma’lumoti.
- Kredensial berilsa LDAP obyektlari, SMB share va o‘qish mumkin bo‘lgan share yo‘llari, RPC endpoint mapping/WMI-DCOM va Impacket user ma’lumoti enum qilinadi.
- Credential bilan `smbmap -r` share/yo‘l ruxsatlarini tekshiradi; NetExec (`nxc`) o‘rnatilgan bo‘lsa `--shares` ham ishlaydi. NetExec paroli Python wrapper’ga stdin orqali o‘tadi va process argv/report’ta yozilmaydi. `nxc` yo‘q bo‘lsa SMBMap natijasi saqlanadi.
- SMB share ro‘yxatidan `ADMIN$`, `C$`, `D$`, `E$`, `IPC$`, `PRINT$` tashqarisidagi share’lar uchun yuklab olishni taklif qiladi. `--download-shares` promptni olib tashlaydi. Har bir share `runs/<nom>/shares/<share>/` ichida o‘z katalog tuzilmasi bilan olinadi; o‘qilmaydigan fayl va xatolar share logida qoladi.
- Yig‘ilgan fayllarda config/credential markerlarni mahalliy tekshiradi. `share-artifact-index.md` faqat fayl yo‘li va marker turini ko‘rsatadi, topilgan maxfiy qiymatlarni ko‘rsatmaydi.
- Har bir run yakunida portlar va yig‘ilgan artefactlarga qarab `TRIAGE.md` yozadi; unda qaysi natija fayllarini keyin ko‘rish kerakligi ko‘rsatiladi.
- Kerbrute orqali username’larni safe mode’da tekshirish, user ro‘yxati bilan AS-REP pre-auth auditi; hisob bilan SPN/Kerberoast auditi.
- Kredensialli Certipy `find` orqali AD CS CA/template misconfig auditi.
- BloodHound.py `All` collector ZIP. Bu tizimdagi BloodHound.py legacy collector; natija CE’ga yuklanishi mumkin, ammo kollektor xatolari bo‘lsa Windows’dagi `SharpHound/SharpHound.exe -c All` bilan to‘plab, CE UI’dan ZIP import qiling.

## Natijalar va maxfiylik

`runs/YYYYMMDD-HHMMSS_NAME_TARGET/` katalogi 0700, fayllari 0600 ruxsat bilan yaratiladi. Unda `SUMMARY.md`, Nmap natijalari, har bir utilita logi, topilgan `users.txt`, BloodHound ZIP, SMB share nusxalari va agar mavjud bo‘lsa AS-REP/Kerberoast hash fayllari bo‘ladi. Share nusxalari va hash fayllarini maxfiy deb saqlang. `--all-ports` hamda SMB yig‘imi ko‘proq vaqt va disk joyi ishlatishi mumkin.

NecroTree parol spray qilmaydi, credential dump/DCSync qilmaydi, persistence o‘rnatmaydi va remote shell’ni avtomatik boshlamaydi. AS-REP/Kerberoast qismi faqat ruxsatli muhitda audit uchun hash so‘raydi. Nmap va protokol so‘rovlari targetga tarmoq trafikini yuboradi.

## Talablar

Python 3; `nmap`, `ldapsearch`, `smbclient`, `rpcclient`, `enum4linux-ng`, `smbmap`, `bloodhound-python`, Impacket `rpcdump.py`, `GetADUsers.py`, `GetNPUsers.py` va `GetUserSPNs.py`, `evil-winrm`, `certipy`, `kerbrute`. NetExec (`nxc`) ixtiyoriy. DNS/web/TLS tekshiruvlariga `dig`, `curl`, `openssl`, `timeout` ishlatiladi. `necro doctor` mavjud buyruqlarni ko‘rsatadi. Ixtiyoriy utilita topilmasa, boshqa tekshiruvlar davom etadi.

## O‘rnatilgan lokal buyruq

Repo’ni olgach, `./install.sh` ishga tushiring. U `~/.local/bin/necro` symlinkini o‘rnatadi; `~/.local/bin` PATH’da bo‘lsa buyruq har katalogdan ishlaydi. Aks holda `python3 ./necro.py ...` deb chaqiring. O‘rnatgich tool’larni yuklab olmaydi yoki sudo ishlatmaydi.

## Eslatma

Faqat o‘zingizga tegishli yoki ruxsat berilgan hostlarda ishlating. Bir target/IP bilan cheklang; CIDR/range qabul qilinmaydi. Kerakli domain/DC/DNS qiymatlarini lab ma’lumotidan kiriting.
