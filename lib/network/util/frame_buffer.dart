import 'package:proxypin/network/http/http.dart';
import 'package:proxypin/network/http/websocket.dart';

/// 实时抓包时单条消息（WebSocket / SSE 长连接）的帧缓冲上限。
///
/// 长连接会持续产生帧，全量保留意味着内存随连接时长无上限增长，界面也会越来越卡。
/// 这里只保留最新的帧，并给消息打上截断标记；收藏/历史导出另有更小的上限。
class CapturedFrameBuffer {
  /// 单条消息最多保留的帧数
  static const int maxFrames = 20000;

  /// 单条消息最多保留的帧载荷字节数
  static const int maxBytes = 32 * 1024 * 1024;

  final HttpMessage message;
  int _bytes = 0;

  CapturedFrameBuffer(this.message);

  /// 追加一帧，超出上限时丢弃最旧的帧。
  ///
  /// 一次回收到上限的 90%：逐帧回收会让每帧都做一次 O(n) 的 removeRange，
  /// 高频长连接（每秒上千帧）下这部分开销比解析本身还大。
  void add(WebSocketFrame frame) {
    final frames = message.messages;
    frames.add(frame);
    _bytes += frame.payloadData.length;
    if (frames.length <= maxFrames && _bytes <= maxBytes) return;

    final keepFrames = maxFrames * 9 ~/ 10;
    final keepBytes = maxBytes * 9 ~/ 10;
    var drop = 0;
    while (frames.length - drop > keepFrames || _bytes > keepBytes) {
      if (frames.length - drop <= 1) break;
      _bytes -= frames[drop].payloadData.length;
      drop++;
    }
    if (drop == 0) return;
    frames.removeRange(0, drop);
    message.messagesTruncated = true;
  }
}
