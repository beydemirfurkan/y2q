# y2q

**RSA ve eliptik eğriye hâlâ nerede bağlı olduğunuzu ve önce neyi taşımanız gerektiğini bulur.**

[English](README.md)

![y2q bir ucu, üç ucu ve bir dizini tarıyor](docs/assets/demo.gif)

y2q, post-kuantum geçiş için bir envanter aracıdır. Bir TLS ya da SSH ucunu,
bir dizini ya da bir repoyu gösterirsiniz; hangi anahtar değişimi ve imza
algoritmalarının kullanıldığını, bunlardan hangisini bir kuantum bilgisayarın
kıracağını ve hangisiyle önce ilgilenmeniz gerektiğini söyler.

RSA kırılmadı; burada bunu söyleyen hiçbir şey yok. y2q bir alarm değil. "Ne
kadar hazırız?" sorusuna bir sayı ve kısa bir listeyle cevap verir.

## Kurulum

```sh
# macOS ve Linux
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/beydemirfurkan/y2q/releases/latest/download/y2q-installer.sh | sh

# Homebrew
brew install beydemirfurkan/tap/y2q

# Windows
powershell -ExecutionPolicy Bypass -c "irm https://github.com/beydemirfurkan/y2q/releases/latest/download/y2q-installer.ps1 | iex"

# Docker
docker run --rm ghcr.io/beydemirfurkan/y2q example.com
```

İsterseniz [sürümler](https://github.com/beydemirfurkan/y2q/releases)
sayfasından hazır dosyayı indirin ya da
`cargo install --git https://github.com/beydemirfurkan/y2q` ile derleyin. Tek
bir dosyadır, ayar dosyası istemez.

## Kullanım

```sh
y2q example.com            # 443 portunda TLS
y2q ssh://example.com      # 22 portunda SSH
y2q .                      # dizindeki anahtarlar, sertifikalar, ayarlar ve kod
y2q -f hosts.txt           # çok sayıda uç, her satırda bir tane
```

Hedefin ne olduğunu y2q kendisi anlar. Bir uç 0 ile 100 arasında puan alır,
bir dizin ise sayım. İkisinde de üç etiket kullanılır:

| Etiket | Anlamı |
|---|---|
| **act now** (şimdi) | Anahtar değişimi ve açık anahtarlı şifreleme. Bugün kaydedilen trafik, büyük bir kuantum bilgisayar ortaya çıktığında çözülebilir; yani risk şimdiden başlamış durumda. RSA-1024 gibi bugün de zayıf olanlar da burada. |
| **plan** (planla) | İmzalar, sertifikalar ve saklanan anahtarlar. Bunlara ancak saldırı anında saldırılabilir; bugün kaydedilen hiçbir şey risk altında değil. NIST 2035'ten sonra kullanımlarına izin vermeyecek. |
| **ok** | Zaten post-kuantum ya da hibrit. |

Her bulgunun yanında y2q'nun ne gördüğü yazar: dosya ve satır ya da
tamamladığı el sıkışma. Biliyorsa, sorunu gideren ayarı da söyler. Puanın
nasıl hesaplandığı: [docs/scoring.md](docs/scoring.md) (İngilizce).

## Neye bakar

| Hedef | y2q ne okur |
|---|---|
| TLS ucu | Bir tarayıcının alacağı anahtar değişimi, sunucunun kabul ettiği post-kuantum gruplar, TLS sürümleri, sertifika zinciri |
| SSH ucu | Sunucunun ilk mesajındaki anahtar değişimi ve host anahtarı algoritmaları |
| Anahtar ve sertifikalar | PEM, DER ve OpenSSH dosyaları: algoritma, anahtar boyu, imza |
| Sunucu ayarları | Post-kuantum anahtar değişimini ya da TLS 1.3'ü dışarıda bırakan OpenSSH, nginx, Apache httpd ve HAProxy ayarları |
| Kaynak kod | Python, JavaScript/TypeScript, Go ve Java/Kotlin API çağrıları, JWT algoritma adları |
| Bağımlılıklar | Tek tür açık anahtarlı kripto için var olan kütüphaneler |

Ağda y2q, bağlanan bir istemcinin yaptığını yapar: bir TLS el sıkışması ve
birkaç ClientHello mesajı, ya da SSH sunucusunun algoritma listesini okumak.
Hiçbir yere giriş yapmaz, uygulama verisi göndermez, verdiğiniz hedefler
dışında hiçbir yere bağlanmaz.

Dosyalarda, testler, dokümanlar ve örnekler altındaki bulgular ayrı listelenir
ve sayıma girmez; başkasından alınmış (vendored) kod taranmaz. Yanlış alarm,
okuyana kaçırılmış bir bulgudan daha pahalıya gelir; y2q yanlış alarmı hata
sayar.

## CI içinde

```yaml
- uses: beydemirfurkan/y2q@v0.1.0
  with:
    fail-on: now
    baseline: .y2q-baseline.json
```

On yıldır RSA kullanan bir kod tabanı ilk gün temiz çıkmaz. Baseline mevcut
durumu kaydeder; derleme yalnızca yeni eklenen bulguda kırılır:

```sh
y2q . --write-baseline .y2q-baseline.json
y2q . --baseline .y2q-baseline.json --fail-on now
```

y2q ayrıca GitHub code scanning için SARIF (`--sarif`), CycloneDX 1.6 kripto
malzeme listesi (`--cbom`) ve düz JSON (`--json`) yazar. `--fail-under 70` bir
ucun puanına göre kapı koyar. Ayrıntılar ve GitLab örneği:
[docs/ci.md](docs/ci.md) (İngilizce).

## Web ne kadar hazır?

4 Aralık 2026'da y2q ile ölçüldü:

| | İlk 1.000 alan adı | İlk 100 `.tr` alan adı |
|---|---:|---:|
| 443 portunda TLS'e cevap veren | 765 | 97 |
| Post-kuantum anahtar değişimi | %62 | %28 |
| Klasik anahtar değişimi, TLS 1.3 | %21 | %48 |
| TLS 1.3 yok | %17 | %24 |
| Post-kuantum sertifika | yok | yok |

Beş dilde en çok yıldız almış 100 reponun 31'inde, testler dışında RSA,
Diffie-Hellman ya da eliptik eğri kriptografisi var; 10'u bunu anahtar
değişimi ya da şifreleme için kullanıyor.

Yöntem, ham veri ve ölçümü tekrarlamak için betikler:
[study/](study/README.md) (İngilizce).

## Neden şimdi

- 2 Aralık 2026'da ABD Ulusal Siber Direktörlük Ofisi, NSA ve CISA,
  [ortak bir açıklamayla](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)
  sektörden ve kamudan post-kuantum kriptografiye geçişi hızlandırmasını
  istedi. Aynı açıklama, son gelişmelerin bugünkü kriptografi için acil ve
  yaygın bir tehdit oluşturmadığını da söylüyor.
- Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI ve Oracle
  aynı gün [destek açıkladı](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography).
- Cloudflare, tamamen post-kuantum olma hedefini 2029'dan
  [2027'ye çekti](https://blog.cloudflare.com/project-quantum-leap/).
- Ekim 2026'da son hâlini alan [NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547),
  RSA, Diffie-Hellman ve eliptik eğri kriptografisini 2030'dan sonra
  kullanımdan kaldırıyor, 2035'ten sonra yasaklıyor.

Bu planların hepsinde ilk adım aynı: eski algoritmaların nerede olduğunu
bulmak. y2q o adımı yapar.

## Sınırlar

- Kaynak kod kuralları satır satır eşleşir, veri akışını izlemez; bir değişken
  üzerinden geçen algoritma adı kaçar.
- Bir uç, y2q'yu çalıştırdığınız yerden ölçülür. Bir CDN başka bir yerden
  farklı cevap verebilir.
- y2q TLS ve SSH'ı kapsar. IPsec, konteyner imajları ve bulut anahtar yönetim
  servisleri henüz kapsamda değil.
- Puan, geçişin ne kadar ilerlediğini söyler; bir güvenlik notu değildir.

## Katkı

Yeni bir kaynak kod kuralı, örnek satırıyla birlikte birkaç satır TOML'dur:
[docs/rules.md](docs/rules.md) ve [CONTRIBUTING.md](CONTRIBUTING.md). Güvenlik
sorunu bildirmek için [SECURITY.md](SECURITY.md).

## Lisans

Apache-2.0
