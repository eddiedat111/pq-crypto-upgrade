# Ký hậu lượng tử cho tài khoản crypto

[English](README.md)

`pq-crypto-upgrade` là bộ công cụ TypeScript để thử nghiệm nâng cấp chữ ký hậu lượng tử (post-quantum) cho tài khoản crypto: khóa ML-DSA-65, statement có chữ ký với phân tách miền (domain separation), và attestation di trú lai cho EVM, liên kết một tài khoản EVM hiện có với một khóa hậu lượng tử mới.

> Trạng thái: v0.1, chưa kiểm toán (unaudited), hướng tới dev/testnet. Dự án này không phải "chống lượng tử tuyệt đối" và tự nó không bảo vệ được tiền. Một attestation đơn thuần không thay đổi luật giao thức của Bitcoin hay Ethereum, và không bảo vệ tiền trừ khi ví, hợp đồng tài khoản hoặc chính chuỗi đó thực thi nó. Đừng dùng nó làm lớp bảo vệ duy nhất cho tiền thật.

## Tính năng

- Khóa và chữ ký ML-DSA-65 (FIPS 204) qua `@noble/post-quantum`: tạo khóa, ký, xác minh, và fingerprint SHA-256 của khóa công khai.
- Statement có phiên bản: mã hóa xác định (deterministic), có tiền tố độ dài, phân tách miền theo `purpose`, `namespace` (ví dụ `eip155:1`), `account`, `nonce` (`bigint`), `issuedAt`, `expiresAt` (giây unix) và payload. Các trường được kiểm tra chặt, nên cùng một payload ký cho chuỗi/tài khoản/mục đích này không thể bị hiểu thành cái khác.
- Attestation di trú lai cho EVM: tài khoản EVM hiện có ký một thông điệp EIP-191 đọc được, cam kết (commit) tới khóa công khai ML-DSA / hash của statement; khóa ML-DSA ký ngược lại. Xác minh sẽ khôi phục địa chỉ EVM và kiểm tra cả hai chữ ký cùng thời hạn. Trong thư viện, chữ ký EVM đến từ callback `signMessage` của ví; trong CLI, bạn ký bằng ví ngoài của mình. Không bao giờ dán khóa riêng EVM vào công cụ này.
- Keystore mã hóa: scrypt + AES-256-GCM của Node `crypto`, mật khẩu đọc từ biến môi trường `PQ_CRYPTO_PASSWORD`. File khóa riêng ghi với quyền `0600` trên POSIX và mặc định không ghi đè file đã có. `--unencrypted` chỉ dành cho phát triển.
- Không tự chế primitive mật mã. Mật mã chỉ đến từ `@noble/post-quantum` (ML-DSA-65), `@noble/curves` (secp256k1), `@noble/hashes` và `crypto` có sẵn của Node cho keystore.

## Giới hạn

- Không tự nâng cấp Bitcoin, Ethereum hay Solana cho bạn. Không thư viện nào đơn phương đổi được luật chữ ký của một chuỗi. Xem [migration playbooks](docs/migration-playbooks.md).
- Không xác minh ML-DSA trên chuỗi (on-chain), và v0.1 không kèm hợp đồng Solidity. Phát hành hợp đồng chưa kiểm thử để người khác sao chép là vô trách nhiệm. Xem [docs/evm-integration.md](docs/evm-integration.md).
- Không lưu trạng thái chống phát lại (replay). Thư viện kiểm tra các trường và thời hạn; việc ghi nhớ nonce nào đã dùng là việc của bên tích hợp.
- Chưa kiểm toán, không phải ví, không phải sản phẩm lưu ký.

## Kích thước khóa và chữ ký

Đo từ `@noble/post-quantum` ML-DSA-65:

| Hạng mục | Byte |
| --- | ---: |
| Khóa công khai | 1952 |
| Khóa bí mật | 4032 |
| Chữ ký | 3309 |

Chúng lớn hơn nhiều so với ECDSA/Ed25519, nên hãy tính trước vào kích thước giao dịch, calldata, lưu trữ và băng thông. Tài liệu này không tuyên bố số đo hiệu năng; chạy `npm run bench` để đo trên máy của bạn.

## Bắt đầu nhanh

Cần Node >= 20. Gói chưa có trên npm. Cài từ GitHub trong dự án của bạn:

```bash
npm install github:eddiedat111/pq-crypto-upgrade
```

npm tự build TypeScript trong lúc cài. Các ví dụ dưới đây chạy CLI đã cài bằng `npx pq-crypto`.

```bash
read -rsp 'Keystore password: ' PQ_CRYPTO_PASSWORD; echo
export PQ_CRYPTO_PASSWORD

npx pq-crypto keygen --out key.json --public-out key.pub.json
npx pq-crypto inspect --public key.pub.json

npx pq-crypto sign --key key.json --message "hello" \
  --namespace eip155:1 --account 0x... --nonce 1 --expires-in 3600 \
  --out signed.json

npx pq-crypto verify --signed signed.json
```

Thay `0x...` bằng tài khoản mà statement nói tới. Dùng `--file message.txt` thay cho `--message` để ký nội dung file, và `--purpose` để đổi mục đích mặc định `"message"`. `keygen` cần `PQ_CRYPTO_PASSWORD` trừ khi bạn truyền `--unencrypted` (chỉ cho dev).

Với attestation lai qua CLI, CLI in ra đúng thông điệp cần ký, bạn ký trong ví của mình rồi đưa chữ ký lại:

```bash
npx pq-crypto attestation-message --key key.json --chain-id 1 \
  --account 0x... --nonce 1 --expires-in 86400 --out pending.json

npx pq-crypto attestation-complete --pending pending.json \
  --evm-signature 0x... --out attestation.json

npx pq-crypto attestation-verify --file attestation.json
```

Hãy đọc thông điệp trước khi ký, kiểm tra đúng chuỗi, tài khoản và fingerprint. Attestation chỉ là bằng chứng liên kết hai khóa; nó không thay đổi gì trên chuỗi cho tới khi có thứ gì đó thực thi nó.

### Sửa mã nguồn

Clone kho mã nếu bạn muốn sửa code hoặc chạy test:

```bash
git clone https://github.com/eddiedat111/pq-crypto-upgrade
cd pq-crypto-upgrade
npm ci
npm test
```

## Thư viện

Ví dụ TypeScript đầy đủ nằm trong [README tiếng Anh](README.md#library). API chính: `generateKeyPair`, `fingerprint`, `signStatement`, `verifySignedStatement`, `createMigrationAttestation`, `verifyMigrationAttestation`. Nonce là `bigint`; `issuedAt`/`expiresAt` là giây unix. Bên xác minh phải tự từ chối statement hết hạn và ghi lại các nonce đã dùng để chống phát lại.

## Tài liệu

- [Migration playbooks](docs/migration-playbooks.md): chuỗi riêng, EVM smart account / ERC-4337, Solana, giới hạn của Bitcoin, xoay/thu hồi khóa, chống replay.
- [Threat model](docs/threat-model.md): Shor so với ECDSA/Ed25519, harvest-now-decrypt-later, giả định và ngoài phạm vi.
- [EVM integration](docs/evm-integration.md): giao diện registry/verifier, thực tế gas/precompile, hướng ERC-4337.
- [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md)

Định dạng có thể thay đổi trước v1.0. Không bao giờ chia sẻ khóa bí mật, mật khẩu keystore hay seed phrase trong issue, pull request hoặc log.

## Đóng góp

Ai cũng đóng góp được, không cần lời mời. Đọc [CONTRIBUTING.md](CONTRIBUTING.md) trước, xem các [issue đang mở](https://github.com/eddiedat111/pq-crypto-upgrade/issues), hoặc hỏi trong [Discussions](https://github.com/eddiedat111/pq-crypto-upgrade/discussions) nếu chưa chắc thay đổi của bạn nên nằm ở đâu. Vấn đề bảo mật gửi qua kênh báo cáo riêng theo [SECURITY.md](SECURITY.md), đừng đăng khóa thật ở bất cứ đâu.

## Giấy phép

[MIT](LICENSE)
