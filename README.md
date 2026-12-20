# NecroTree

NecroTree — ruxsat berilgan HTB/CTF yoki o‘zingiz boshqaradigan Active Directory labida bitta hostni tekshiruvchi Python orkestratori. U yangi eksploit yozmaydi: tizimda o‘rnatilgan Nmap, LDAP, Samba, Impacket, BloodHound.py va Evil-WinRM utilitalarini tartibli chaqiradi.

## Tez boshlash

```bash
necro doctor
necro run 10.10.10.10 -d corp.local -u alice --dc-host dc01.corp.local
```

Ish boshlanishida ruxsat borligini tasdiqlash so‘raladi. Domen paroli yashirin terminal promptida olinadi; password faylga yoki hisobotga yozilmaydi. To‘liq natija vaqt belgili `runs/` ichiga tushadi.

Kerakli holatga qarab:

```bash
# 12 ta qo‘shimcha AD bilan bog‘liq UDP portini ham ko‘rish
necro run 10.10.10.10 -d corp.local -u alice --udp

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

## Nimani yig‘adi

- 34 TCP portda Nmap `-sV -sC` tekshiruvi; `--udp` bilan 12 UDP port.
- Anonim LDAP RootDSE, user/group/computer, OU/GPO/trust, password-policy hamda configuration partition’dagi PKI/CA obyektlari (server ruxsatiga qarab); credential bilan qidiruvlar kengayadi.
- Anonim SMB share, RPC endpoint mapping/domain info, user va group tekshiruvi; `enum4linux-ng`.
- Ochiq DNS’da SOA, reverse, LDAP/Kerberos SRV; HTTP/WinRM javob sarlavhalari; TLS sertifikat/handshake ma’lumoti.
- Kredensial berilsa LDAP obyektlari, SMB share va o‘qish mumkin bo‘lgan share yo‘llari, RPC endpoint mapping/WMI-DCOM va Impacket user ma’lumoti enum qilinadi.
- Kerbrute orqali username’larni safe mode’da tekshirish, user ro‘yxati bilan AS-REP pre-auth auditi; hisob bilan SPN/Kerberoast auditi.
- Kredensialli Certipy `find` orqali AD CS CA/template misconfig auditi.
- BloodHound.py `All` collector ZIP. Bu tizimdagi BloodHound.py legacy collector; natija CE’ga yuklanishi mumkin, ammo kollektor xatolari bo‘lsa Windows’dagi `SharpHound/SharpHound.exe -c All` bilan to‘plab, CE UI’dan ZIP import qiling.

## Natijalar va maxfiylik

`runs/YYYYMMDD-HHMMSS_TARGET/` katalogi 0700, fayllari 0600 ruxsat bilan yaratiladi. Unda `SUMMARY.md`, Nmap natijalari, har bir utilita logi, topilgan `users.txt`, BloodHound ZIP va agar mavjud bo‘lsa AS-REP/Kerberoast hash fayllari bo‘ladi. Hash fayllarini maxfiy deb saqlang.

NecroTree parol spray qilmaydi, credential dump/DCSync qilmaydi, persistence o‘rnatmaydi va remote shell’ni avtomatik boshlamaydi. AS-REP/Kerberoast qismi faqat ruxsatli muhitda audit uchun hash so‘raydi. Nmap va protokol so‘rovlari targetga tarmoq trafikini yuboradi.

## Talablar

Python 3; `nmap`, `ldapsearch`, `smbclient`, `rpcclient`, `enum4linux-ng`, `smbmap`, `bloodhound-python`, Impacket `rpcdump.py`, `GetADUsers.py`, `GetNPUsers.py` va `GetUserSPNs.py`, `evil-winrm`, `certipy`, `kerbrute`. DNS/web/TLS tekshiruvlariga `dig`, `curl`, `openssl`, `timeout` ishlatiladi. `necro doctor` mavjud buyruqlarni ko‘rsatadi. Ixtiyoriy utilita topilmasa, boshqa tekshiruvlar davom etadi.

## O‘rnatilgan lokal buyruq

Repo’ni olgach, `./install.sh` ishga tushiring. U `~/.local/bin/necro` symlinkini o‘rnatadi; `~/.local/bin` PATH’da bo‘lsa buyruq har katalogdan ishlaydi. Aks holda `python3 ./necro.py ...` deb chaqiring. O‘rnatgich tool’larni yuklab olmaydi yoki sudo ishlatmaydi.

## Eslatma

Faqat o‘zingizga tegishli yoki ruxsat berilgan hostlarda ishlating. Bir target/IP bilan cheklang; CIDR/range qabul qilinmaydi. Kerakli domain/DC/DNS qiymatlarini lab ma’lumotidan kiriting.
