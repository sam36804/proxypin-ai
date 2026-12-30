import 'dart:convert';
import 'dart:math';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:proxypin/ui/component/utils.dart';
import 'package:proxypin/utils/lang.dart';
import 'package:proxypin/utils/num.dart';

import '../../l10n/app_localizations.dart';
import '../../network/util/frame_buffer.dart';
import '../../network/util/localizations.dart' as app_locale;
import '../../network/http/http.dart';
import '../../network/http/websocket.dart';
import '../../utils/platform.dart';
import '../component/app_dialog.dart';
import '../component/json/json_text.dart';
import '../component/json/json_viewer.dart';
import '../component/json/theme.dart';

/// WS 帧导出文件名：binary(protobuf) 用 .bin，其余用 .txt；带方向(C/S)与时间戳避免同名覆盖。
String webSocketExportFileName(WebSocketFrame frame) {
  final ext = frame.isBinary ? 'bin' : 'txt';
  final direction = frame.isFromClient ? 'C' : 'S';
  return 'websocket_${direction}_${frame.time.millisecondsSinceEpoch}.$ext';
}

/// 帧截断提示：长连接帧数/字节数超过实时抓包上限后，最早的帧会被丢弃。
Widget _truncatedNotice(BuildContext context) {
  final color = Theme.of(context).colorScheme.tertiary;
  final text = app_locale.Localizations.isZH
      ? '帧数超过实时抓包上限，已丢弃最早的帧（最近 ${CapturedFrameBuffer.maxFrames} 帧保留）'
      : 'Frame limit reached, oldest frames dropped (latest ${CapturedFrameBuffer.maxFrames} kept)';
  return Padding(
      padding: const EdgeInsets.fromLTRB(4, 2, 4, 8),
      child: Row(children: [
        Icon(Icons.info_outline, size: 13, color: color),
        const SizedBox(width: 4),
        Expanded(child: Text(text, style: TextStyle(fontSize: 11, color: color))),
      ]));
}

/// 合并 request/response 帧并按时间排序。
/// 详情面板在抓包高频时会频繁重建，避免每次都复制 + 全量排序：
/// 两侧列表本身按到达顺序追加，用归并即可，并按（帧数 + 末帧身份）缓存结果。
class FrameMergeCache {
  static const int _maxEntries = 8;
  static final Map<String, _MergeEntry> _entries = {};

  static List<WebSocketFrame> of(HttpRequest request, HttpResponse? response) {
    final requestFrames = request.messages;
    final responseFrames = response?.messages ?? const <WebSocketFrame>[];
    final key = request.requestId;
    final cached = _entries[key];
    if (cached != null && cached.matches(requestFrames, responseFrames)) {
      return cached.frames;
    }
    final merged = _merge(requestFrames, responseFrames);
    _entries.remove(key);
    _entries[key] = _MergeEntry(requestFrames, responseFrames, merged);
    if (_entries.length > _maxEntries) {
      _entries.remove(_entries.keys.first);
    }
    return merged;
  }

  static List<WebSocketFrame> _merge(List<WebSocketFrame> a, List<WebSocketFrame> b) {
    if (b.isEmpty) return List.of(a);
    if (a.isEmpty) return List.of(b);
    final result = <WebSocketFrame>[];
    var i = 0, j = 0;
    while (i < a.length && j < b.length) {
      result.add(a[i].time.compareTo(b[j].time) <= 0 ? a[i++] : b[j++]);
    }
    while (i < a.length) {
      result.add(a[i++]);
    }
    while (j < b.length) {
      result.add(b[j++]);
    }
    return result;
  }
}

class _MergeEntry {
  final int requestCount;
  final int responseCount;
  final int requestLastId;
  final int responseLastId;
  final List<WebSocketFrame> frames;

  _MergeEntry(List<WebSocketFrame> request, List<WebSocketFrame> response, this.frames)
      : requestCount = request.length,
        responseCount = response.length,
        requestLastId = request.isEmpty ? 0 : identityHashCode(request.last),
        responseLastId = response.isEmpty ? 0 : identityHashCode(response.last);

  bool matches(List<WebSocketFrame> request, List<WebSocketFrame> response) {
    return requestCount == request.length &&
        responseCount == response.length &&
        requestLastId == (request.isEmpty ? 0 : identityHashCode(request.last)) &&
        responseLastId == (response.isEmpty ? 0 : identityHashCode(response.last));
  }
}

///以聊天对话框样式展示websocket消息
class Websocket extends StatelessWidget {
  final ValueWrap<HttpRequest> request;
  final ValueWrap<HttpResponse> response;

  const Websocket(this.request, this.response, {super.key});

  @override
  Widget build(BuildContext context) {
    AppLocalizations localizations = AppLocalizations.of(context)!;

    var request = this.request.get();
    if (request == null) {
      return const SizedBox();
    }
    var response = this.response.get();
    List<WebSocketFrame> messages = FrameMergeCache.of(request, response);
    final truncated = request.messagesTruncated || (response?.messagesTruncated ?? false);
    final noticeCount = truncated ? 1 : 0;

    return ListView.builder(
      padding: const EdgeInsets.only(bottom: 15),
      itemCount: messages.length + noticeCount,
      itemBuilder: (context, index) {
        if (truncated && index == 0) {
          return _truncatedNotice(context);
        }
        var message = messages[index - noticeCount];
        var avatar = SelectionContainer.disabled(
            child: CircleAvatar(
                backgroundColor: message.isFromClient ? Colors.green : Colors.blue,
                child:
                    Text(message.isFromClient ? 'C' : 'S', style: const TextStyle(fontSize: 18, color: Colors.white))));

        var previewButton = IconButton(
          tooltip: "Preview",
          onPressed: () {
            showDialog(context: context, builder: (context) => PacketPreviewDialog(bytes: message.payloadData));
          },
          icon: Icon(Icons.expand_more, color: ColorScheme.of(context).primary),
        );

        return Padding(
            padding: const EdgeInsets.only(bottom: 5),
            child: Row(
              mainAxisAlignment: message.isFromClient ? MainAxisAlignment.start : MainAxisAlignment.end,
              children: [
                if (message.isFromClient) avatar,
                const SizedBox(width: 8),
                Flexible(
                  child: Column(
                      crossAxisAlignment: message.isFromClient ? CrossAxisAlignment.start : CrossAxisAlignment.end,
                      children: [
                        SelectionContainer.disabled(
                            child:
                                Text(message.time.format(), style: const TextStyle(fontSize: 12, color: Colors.grey))),
                        Row(mainAxisSize: MainAxisSize.min, children: [
                          if (!message.isFromClient) previewButton,
                          Flexible(
                            child: Container(
                                padding: const EdgeInsets.all(8),
                                decoration: BoxDecoration(
                                  color: message.isFromClient
                                      ? Colors.green.withValues(alpha: 0.26)
                                      : Colors.blue.withValues(alpha: 0.3),
                                  borderRadius: BorderRadius.circular(10),
                                ),
                                child: SelectableText(
                                  "${message.payloadDataAsString}${message.isBinary ? ' ${getPackage(message.payloadLength)}' : ''}",
                                  maxLines: 3,
                                  minLines: 1,
                                  contextMenuBuilder: (context, editableTextState) =>
                                      contextMenu(context, editableTextState,
                                          customItem: ContextMenuButtonItem(
                                            label: localizations.download,
                                            onPressed: () async {
                                              final saved = await FilePicker.saveFile(
                                                  fileName: webSocketExportFileName(message),
                                                  bytes: message.payloadData);
                                              if (saved != null && context.mounted) {
                                                CustomToast.success(localizations.saveSuccess).show(context);
                                              }
                                            },
                                            type: ContextMenuButtonType.custom,
                                          )),
                                )),
                          ),
                          if (message.isFromClient) previewButton,
                        ])
                      ]),
                ),
                const SizedBox(width: 8),
                if (!message.isFromClient) avatar,
              ],
            ));
      },
    );
  }
}

class PacketPreviewDialog extends StatefulWidget {
  final List<int> bytes;

  const PacketPreviewDialog({super.key, required this.bytes});

  @override
  State<PacketPreviewDialog> createState() => _PacketPreviewDialogState();
}

class _PacketPreviewDialogState extends State<PacketPreviewDialog> {
  int tabIndex = 0; // 0: HEX, 1: TEXT

  @override
  Widget build(BuildContext context) {
    var tabs = [
      if (isJsonText(widget.bytes)) const Tab(text: "JSON Text"),
      if (isJsonText(widget.bytes)) const Tab(text: "JSON"),
      const Tab(text: "TEXT"),
      const Tab(text: "HEX"),
    ];

    return AlertDialog(
      content: SizedBox(
        width: min(MediaQuery.of(context).size.width * 0.8, 700),
        height: min(MediaQuery.of(context).size.height * 0.6, 650),
        child: DefaultTabController(
          length: tabs.length,
          initialIndex: tabIndex,
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            TabBar(
              tabs: tabs,
              onTap: (index) {
                setState(() {
                  tabIndex = index;
                });
              },
            ),
            Expanded(
              child: TabBarView(children: [
                if (isJsonText(widget.bytes))
                  SingleChildScrollView(padding: const EdgeInsets.all(8.0), child: jsonText()),
                if (isJsonText(widget.bytes))
                  SingleChildScrollView(padding: const EdgeInsets.all(8.0), child: jsonView()),
                // TEXT
                SingleChildScrollView(
                  padding: const EdgeInsets.all(8),
                  child: SelectableText(safeTextPreview(widget.bytes)),
                ),

                // HEX
                SingleChildScrollView(
                  padding: const EdgeInsets.all(8),
                  child: SelectableText(widget.bytes.map(intToHex).join(" ")),
                ),
              ]),
            ),
          ]),
        ),
      ),
      actions: [
        TextButton(
            onPressed: () => Navigator.of(context).pop(),
            child: Text(MaterialLocalizations.of(context).closeButtonLabel))
      ],
    );
  }

  Widget jsonText() {
    String body = utf8.decode(widget.bytes, allowMalformed: true);
    dynamic jsonData;
    try {
      jsonData = json.decode(body);
    } catch (e) {
      jsonData = null;
    }

    if (jsonData == null) {
      return SelectableText(safeTextPreview(widget.bytes));
    }

    return JsonText(json: jsonData, indent: Platforms.isDesktop() ? '    ' : '  ', colorTheme: ColorTheme.of(context));
  }

  Widget jsonView() {
    String body = utf8.decode(widget.bytes, allowMalformed: true);
    dynamic jsonData;
    try {
      jsonData = json.decode(body);
    } catch (e) {
      jsonData = null;
    }

    if (jsonData == null) {
      return SelectableText(safeTextPreview(widget.bytes));
    }

    return JsonViewer(json.decode(body), colorTheme: ColorTheme.of(context));
  }

  //判断是否是json格式
  bool isJsonText(List<int> bytes) {
    return bytes.isNotEmpty && (bytes[0] == 0x7B || bytes[0] == 0x5B);
  }

  /// Format bytes as hex-dump string: 4 bytes per group (8 hex digits), space between groups, line break every 16 bytes
  String formatHexDump(List<int> bytes) {
    final buffer = StringBuffer();

    // 每8个字节为一组，用空格分隔，组之间换行
    for (int i = 0; i < bytes.length; i++) {
      // 添加当前十六进制部分
      buffer.write(bytes[i].toRadixString(16).padLeft(2, '0'));
      if ((i + 1) % 2 == 0 && i != bytes.length - 1) {
        buffer.write(' ');
      }
    }
    return buffer.toString();
  }

  /// Decode bytes to string, non-printable as '.'
  String safeTextPreview(List<int> bytes) {
    try {
      return utf8.decode(bytes);
    } catch (_) {
      return bytes.map((b) => b >= 32 && b <= 126 ? String.fromCharCode(b) : '.').join();
    }
  }
}
