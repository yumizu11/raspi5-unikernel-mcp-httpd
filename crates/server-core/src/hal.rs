//! QEMU および Raspberry Pi 5 実機で共通利用するハードウェア抽象化トレイト（HAL）

pub const SECTOR_SIZE: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockError {
    IoError,
    OutOfBounds,
    UnalignedBuffer,
    DeviceNotReady,
}

/// 512バイトセクタ単位の永続ストレージ抽象化（VirtIO-Blk / BCM2712 SDHCI / テスト用RAMディスク）
pub trait BlockDevice {
    /// デバイス全体のセクタ総数を返す
    fn sector_count(&self) -> u64;

    /// `start_sector` から `buf.len() / 512` セクタ分を読み取る
    fn read_sectors(&mut self, start_sector: u64, buf: &mut [u8]) -> Result<(), BlockError>;

    /// `start_sector` から `buf.len() / 512` セクタ分を書き込む
    fn write_sectors(&mut self, start_sector: u64, buf: &[u8]) -> Result<(), BlockError>;

    /// 書き込みキャッシュを永続メディアへフラッシュする
    fn flush(&mut self) -> Result<(), BlockError>;
}

/// ハードウェア真性乱数源（VirtIO-RNG / BCM2712 RNG200）
pub trait EntropySource {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), ()>;
}

/// 単調増加タイマーおよびNTP補正付き現在時刻クロック
pub trait Clock {
    /// 起動からの単調増加ミリ秒（タイムアウト・レートリミット計算用）
    fn monotonic_ms(&self) -> u64;

    /// NTP等で同期済みの現在UTC時刻（Unixエポック秒）。未同期時は `None`
    fn wall_clock_unix_secs(&self) -> Option<u64>;

    /// NTP同期成功時に現在UTC時刻（Unixエポック秒）を設定する
    fn set_wall_clock_unix_secs(&mut self, unix_secs: u64);
}
