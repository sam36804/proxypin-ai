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

/// 上游在 Content-Length 指定的 body 传完前关闭连接：
/// 抓包侧必须给出一条带 bodyIncomplete 标记的响应，
/// 而不是让请求在列表里永远停在 pending。
void main() {
  const int proxyPort = 19090;
  const int originPort = 18087;

  late Server proxy;
  late ServerSocket origin;
  final listener = _RecordingListener();

  setUpAll(() async {
    origin = await ServerSocket.bind(InternetAddress.loopbackIPv4, originPort);
    origin.listen((socket) {
      socket.listen((_) {}, onError: (_) {}, cancelOnError: true);
      () async {
        try {
          socket.add(utf8.encode('HTTP/1.1 200 OK\r\n'
              'Content-Type: text/plain\r\n'
              'Content-Length: 1000\r\n'
              '\r\n'));
          socket.add(utf8.encode('partial-body'));
          await socket.flush();
          // 只发了 12/1000 字节就断开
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

  test('truncated upstream response is reported as incomplete instead of pending forever', () async {
    final socket = await Socket.connect(InternetAddress.loopbackIPv4, proxyPort);
    final done = Completer<void>();
    socket.listen((_) {}, onDone: () => done.isCompleted ? null : done.complete(), onError: (_) {});

    socket.write('GET http://127.0.0.1:$originPort/partial HTTP/1.1\r\n'
        'Host: 127.0.0.1:$originPort\r\n'
        '\r\n');
    await socket.flush();

    await done.future.timeout(const Duration(seconds: 20));
    socket.destroy();

    // 关闭事件是异步上报的，给代理一点时间收尾
    for (var i = 0; i < 100 && listener.response == null; i++) {
      await Future.delayed(const Duration(milliseconds: 50));
    }

    final response = listener.response;
    expect(response, isNotNull, reason: '上游中途断开也要上报响应，否则列表永久 pending');
    expect(response!.status.code, 200);
    expect(response.bodyIncomplete, isTrue);
    expect(response.body, isNotNull);
    expect(utf8.decode(response.body!), 'partial-body');
    expect(response.request, isNotNull);
  });
}

class _RecordingListener extends EventListener {
  HttpResponse? response;

  @override
  void onRequest(Channel channel, HttpRequest request) {}

  @override
  void onResponse(ChannelContext channelContext, HttpResponse response) => this.response = response;

  @override
  void onMessage(Channel channel, HttpMessage message, WebSocketFrame frame) {}
}
