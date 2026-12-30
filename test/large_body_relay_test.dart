import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:proxypin/network/bin/configuration.dart';
import 'package:proxypin/network/bin/listener.dart';
import 'package:proxypin/network/channel/channel.dart';
import 'package:proxypin/network/channel/channel_context.dart';
import 'package:proxypin/network/channel/network.dart';
import 'package:proxypin/network/handle/http_proxy_handle.dart';
import 'package:proxypin/network/http/codec.dart';
import 'package:proxypin/network/http/http.dart';
import 'package:proxypin/network/http/websocket.dart';
import 'package:proxypin/network/util/byte_buf.dart';

/// 超过抓包缓冲上限（[Codec.maxBodyLength]）的响应体：
/// 客户端必须收到完整内容，抓包侧必须留下一条带截断预览的记录，
/// 而不是抛 ParserException 把连接打断、或在列表里永远 pending。
void main() {
  const int proxyPort = 19089;
  const int originPort = 18086;
  const int bodySize = Codec.maxBodyLength + 512 * 1024;

  late Server proxy;
  late ServerSocket origin;
  final listener = _RecordingListener();

  setUpAll(() async {
    origin = await ServerSocket.bind(InternetAddress.loopbackIPv4, originPort);
    origin.listen((socket) {
      final payload = List<int>.filled(bodySize, 0x41);
      final head = 'HTTP/1.1 200 OK\r\n'
          'Content-Type: application/octet-stream\r\n'
          'Content-Length: ${payload.length}\r\n'
          '\r\n';
      socket.listen((_) {}, onError: (_) {}, cancelOnError: true);
      () async {
        try {
          socket.add(utf8.encode(head));
          // 分片写出，模拟真实大文件传输
          for (var offset = 0; offset < payload.length; offset += 64 * 1024) {
            final end = offset + 64 * 1024 > payload.length ? payload.length : offset + 64 * 1024;
            socket.add(payload.sublist(offset, end));
            await socket.flush();
          }
          await socket.flush();
          await socket.close();
        } catch (_) {}
      }();
    });

    final config = Configuration.fromJson({
      'enableSsl': false,
      'enableSocks5': false,
      'enableSystemProxy': false,
      'enabledHttp2': false,
    });
    config.port = proxyPort;
    proxy = Server(config, listener: listener);
    proxy.initChannel((channel) {
      channel.dispatcher.handle(
        HttpRequestCodec(),
        HttpResponseCodec(),
        HttpProxyChannelHandler(listener: listener, interceptors: []),
      );
    });
    await proxy.bind(proxyPort);
  });

  tearDownAll(() async {
    await proxy.stop();
    await origin.close();
  });

  test('oversized response body is relayed intact and captured truncated', () async {
    final socket = await Socket.connect(InternetAddress.loopbackIPv4, proxyPort);
    var received = 0;
    final done = Completer<void>();
    socket.listen((data) {
      received += data.length;
    }, onDone: () => done.isCompleted ? null : done.complete(), onError: (_) {});

    socket.write('GET http://127.0.0.1:$originPort/big.bin HTTP/1.1\r\n'
        'Host: 127.0.0.1:$originPort\r\n'
        '\r\n');
    await socket.flush();

    await done.future.timeout(const Duration(seconds: 20));
    socket.destroy();

    // headers + 完整 body
    expect(received, greaterThan(bodySize), reason: '客户端必须收到完整 body（含响应头）');

    final response = listener.response;
    expect(response, isNotNull, reason: '大 body 响应也要上报抓包记录');
    expect(response!.status.code, 200);
    expect(response.bodyTruncated, isTrue, reason: '超过缓冲上限时 body 只能保留截断预览');
    expect(response.body, isNotNull);
    expect(response.body!.length, lessThan(bodySize));
    expect(response.body!.length, greaterThan(0));
    expect(response.request, isNotNull, reason: '响应要能关联到请求，否则列表无法更新');
    expect(listener.requests, isNotEmpty);
  });
}

class _RecordingListener extends EventListener {
  final List<HttpRequest> requests = [];
  HttpResponse? response;

  @override
  void onRequest(Channel channel, HttpRequest request) => requests.add(request);

  @override
  void onResponse(ChannelContext channelContext, HttpResponse response) => this.response = response;

  @override
  void onMessage(Channel channel, HttpMessage message, WebSocketFrame frame) {}
}
