import 'package:proxypin/network/channel/channel.dart';
import 'package:proxypin/network/channel/channel_context.dart';
import 'package:proxypin/network/http/http.dart';
import 'package:proxypin/network/http/websocket.dart';
import 'package:proxypin/network/util/logger.dart';

///请求和响应事件监听
abstract class EventListener {
  void onRequest(Channel channel, HttpRequest request);

  void onResponse(ChannelContext channelContext, HttpResponse response);

  void onMessage(Channel channel, HttpMessage message, WebSocketFrame frame) {}
}


class CombinedEventListener extends EventListener {
  final List<EventListener> listeners;

  CombinedEventListener(this.listeners);

  @override
  void onRequest(Channel channel, HttpRequest request) {
    for (var element in listeners) {
      _guard('onRequest', element, () => element.onRequest(channel, request));
    }
  }

  @override
  void onResponse(ChannelContext channelContext, HttpResponse response) {
    for (var element in listeners) {
      _guard('onResponse', element, () => element.onResponse(channelContext, response));
    }
  }

  @override
  void onMessage(Channel channel, HttpMessage message, WebSocketFrame frame) {
    for (var element in listeners) {
      _guard('onMessage', element, () => element.onMessage(channel, message, frame));
    }
  }

  /// 监听器异常不能冒泡到代理转发链路：UI/插件里的一个 bug 不该中断正常请求。
  static void _guard(String hook, EventListener listener, void Function() invoke) {
    try {
      invoke();
    } catch (error, trace) {
      logger.e('listener $hook failed (${listener.runtimeType})', error: error, stackTrace: trace);
    }
  }
}
