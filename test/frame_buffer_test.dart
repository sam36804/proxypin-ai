import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:proxypin/network/http/http.dart';
import 'package:proxypin/network/http/websocket.dart';
import 'package:proxypin/network/util/frame_buffer.dart';

WebSocketFrame _frame(int index, {int payloadBytes = 16}) {
  return WebSocketFrame(
    fin: true,
    opcode: 0x01,
    mask: false,
    payloadLength: payloadBytes,
    maskingKey: 0,
    payloadData: Uint8List.fromList(List.filled(payloadBytes, index % 255)),
    time: DateTime.fromMillisecondsSinceEpoch(1710000000000 + index),
  );
}

void main() {
  test('frame buffer keeps newest frames and flags truncation', () {
    final message = HttpRequest(HttpMethod.get, 'wss://example.com/ws');
    final buffer = CapturedFrameBuffer(message);
    final total = CapturedFrameBuffer.maxFrames + 500;

    for (var i = 0; i < total; i++) {
      buffer.add(_frame(i));
    }

    expect(message.messagesTruncated, isTrue);
    expect(message.messages.length, lessThanOrEqualTo(CapturedFrameBuffer.maxFrames));
    // 最新的帧一定还在，且顺序保持递增
    expect(message.messages.last.time.millisecondsSinceEpoch, 1710000000000 + total - 1);
    for (var i = 1; i < message.messages.length; i++) {
      expect(
        message.messages[i].time.isAfter(message.messages[i - 1].time) ||
            message.messages[i].time.isAtSameMomentAs(message.messages[i - 1].time),
        isTrue,
      );
    }
  });

  test('frame buffer caps total payload bytes', () {
    final message = HttpRequest(HttpMethod.get, 'wss://example.com/ws');
    final buffer = CapturedFrameBuffer(message);
    const payload = 512 * 1024;
    final frames = CapturedFrameBuffer.maxBytes ~/ payload + 10;

    for (var i = 0; i < frames; i++) {
      buffer.add(_frame(i, payloadBytes: payload));
    }

    final bytes = message.messages.fold<int>(0, (sum, frame) => sum + frame.payloadData.length);
    expect(bytes, lessThanOrEqualTo(CapturedFrameBuffer.maxBytes));
    expect(message.messagesTruncated, isTrue);
    expect(message.messages.last.time.millisecondsSinceEpoch, 1710000000000 + frames - 1);
  });

  test('small connections are not flagged as truncated', () {
    final message = HttpRequest(HttpMethod.get, 'wss://example.com/ws');
    final buffer = CapturedFrameBuffer(message);

    for (var i = 0; i < 10; i++) {
      buffer.add(_frame(i));
    }

    expect(message.messages.length, 10);
    expect(message.messagesTruncated, isFalse);
  });
}
