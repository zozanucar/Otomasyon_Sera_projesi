<img width="1600" height="1204" alt="Akıllı sera otomasyonu" src="https://github.com/user-attachments/assets/6fac91fb-7189-4746-8adc-4fd07554ef58" />

# 🌿 Akıllı Sera Otomasyonu

**ZEE** ekibi olarak bir hackathon için geliştirdiğimiz, iki STM32 kartından oluşan sera izleme ve otomasyon sistemi.

Sistem sensör verilerine sadece tepki vermez. Sıcaklık, nem ve su akışındaki **değişim hızını (trend)** hesaplayarak birkaç dakika sonrasını tahmin eder ve risk oluşmadan önce önlem alır.

## 🧠 Nasıl çalışıyor?

```
 [Sensör kartı - STM32F407]                    [Ekran kartı - STM32F411 Black Pill]
  DHT22 + su akış sensörü                        16x2 LCD + buzzer
          │                                               ▲
          ▼                                               │
  Trend hesabı + risk tahmini                     Veriyi gösterir,
  Step motor / röle kontrolü                      riskte alarm çalar
          │                                               ▲
          └──► ESP-01 ──── Wi-Fi (TCP, şifreli) ────► ESP-01
```

### Risk tahminleri

| Risk | Nasıl tespit ediliyor? | Ne yapılıyor? |
|---|---|---|
| 🍄 **Küf riski** | Sıcaklık ve nemin 3 dk sonra eşikleri (24 °C, %80) aşacağı tahmin edilirse | Step motor ile havalandırma açılır |
| ❄️ **Don riski** | Sıcaklığın 3 dk içinde hızla düşeceği tahmin edilirse | Don önleme rölesi devreye girer |
| 💧 **Akış anormalliği** | Su akışında 30 sn içinde ani değişim tahmin edilirse | Akış rölesi devreye girer |

Sensörlerdeki küçük dalgalanmaların yanlış alarma yol açmaması için gürültü eşikleri (noise floor) kullanılıyor.

## 🔐 Güvenli veri iletimi

İki kart arasındaki veri düz metin olarak gönderilmiyor:

- **AES-128-CTR** ile şifreleniyor.
- **HMAC-SHA256** ile doğrulanıyor, yani yolda değiştirilen paket kabul edilmiyor.
- Her pakette oturum kimliği ve sayaç bulunuyor, bu sayede eski paketler tekrar gönderilemiyor.

Şifreleme kodu harici bir kütüphane kullanılmadan [`secure_telemetry.c`](HackathZee_Sera/Core/Src/secure_telemetry.c) dosyasında yazıldı.

## 🛠️ Donanım

**Sensör kartı (`HackathZee_Sera/`)**
- STM32F407 Discovery (STM32F407VGT6)
- DHT22 sıcaklık ve nem sensörü
- Su akış sensörü (darbe sayarak debi ölçümü)
- Step motor (havalandırma)
- 2 adet röle modülü
- ESP-01 Wi-Fi modülü (UART, AT komutları)

**Ekran kartı (`target_blackpill/`)**
- STM32F411 Black Pill (STM32F411CEU6)
- I2C 16x2 LCD ekran
- Buzzer (PWM ile)
- ESP-01 Wi-Fi modülü (erişim noktası olarak)

## 💻 Yazılım

- C (STM32 HAL kütüphanesi)
- STM32CubeIDE ve STM32CubeMX
- ESP-01 için AT komutları

## 📁 Proje yapısı

```
HackathZee_Sera/      # Sensör + kontrol kartı (STM32F407)
  Core/Src/main.c               # Sensör okuma, trend/risk tahmini, motor/röle kontrolü
  Core/Src/secure_telemetry.c   # AES-128-CTR + HMAC-SHA256
target_blackpill/     # Ekran + alarm kartı (STM32F411)
  Core/Src/main.c               # Veri alma, LCD ve buzzer kontrolü
```

## ⚙️ Çalıştırma

1. Repoyu klonla:
   ```bash
   git clone https://github.com/zozanucar/Otomasyon_Sera_projesi.git
   ```
2. STM32CubeIDE'de `HackathZee_Sera` ve `target_blackpill` klasörlerini **File → Import → Existing Projects into Workspace** ile aç.
3. Her iki projede `Core/Inc/secure_link_config.example.h` dosyasını aynı klasöre `secure_link_config.h` adıyla kopyala. İçindeki Wi-Fi adı, şifre ve eşleşme anahtarını doldur. Değerler iki kartta da aynı olmalı.
   > Bu dosya şifre içerdiği için `.gitignore` ile repodan hariç tutuluyor, GitHub'a yüklenmez.
4. Her projeyi derleyip kendi kartına yükle (Run → Debug veya Run).
