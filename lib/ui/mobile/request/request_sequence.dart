import 'dart:collection';

import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter_toastr/flutter_toastr.dart';
import 'package:get/get.dart';
import 'package:proxypin/l10n/app_localizations.dart';
import 'package:proxypin/network/bin/server.dart';
import 'package:proxypin/network/http/http.dart';
import 'package:proxypin/network/http/http_client.dart';
import 'package:proxypin/ui/component/multi_select_controller.dart';
import 'package:proxypin/ui/component/selection_action_bar.dart';
import 'package:proxypin/ui/component/utils.dart';
import 'package:proxypin/ui/desktop/request/request.dart';
import 'package:proxypin/ui/mobile/request/request.dart';
import 'package:proxypin/utils/export_request.dart';
import 'package:proxypin/utils/keyword_highlight.dart';
import 'package:proxypin/ai/ai_assistant.dart'
    show
        openAiBatchAnalysis,
        openAiBatchScript,
        openAiMultiCheckinScript,
        openAiOneTapAnalysis,
        AiCaptureSource,
        AiFilterState;
import 'package:proxypin/utils/listenable_list.dart';

import '../../../network/channel/host_port.dart' show ProxyInfo;
import '../../../utils/lang.dart';
import '../../component/model/search_model.dart';

///请求序列 列表
///@author wanghongen
class RequestSequence extends StatefulWidget {
  final ListenableList<HttpRequest> container;
  final ProxyServer proxyServer;
  final bool displayDomain;
  final bool? sortDesc;
  final Function(List<HttpRequest>)? onRemove;
  final MultiSelectController selectionController;

  const RequestSequence(
      {super.key,
      required this.container,
      required this.proxyServer,
      this.displayDomain = true,
      this.onRemove,
      this.sortDesc,
      required this.selectionController});

  @override
  State<StatefulWidget> createState() {
    return RequestSequenceState();
  }
}

class RequestSequenceState extends State<RequestSequence> with AutomaticKeepAliveClientMixin {
  late final MultiSelectListener<String> selectionListener;

  ///显示的请求列表 最新的在前面
  Queue<HttpRequest> view = Queue();
  bool changing = false;

  ///请求id对应的响应刷新回调
  final Map<String, VoidCallback> responseCallbacks = {};

  /// view 中的 requestId 集合：Queue.contains 是 O(n)，每条响应都扫一遍会退化成 O(n²)
  final Set<String> _viewIds = <String>{};

  bool sortDesc = true;

  //搜索的内容
  SearchModel? searchModel;

  //AI 自然语言过滤（只隐藏显示不删数据，清除恢复全部）
  final AiFilterState _aiFilter = AiFilterState();

  //关键词高亮监听
  late VoidCallback highlightListener;

  MultiSelectController get selectionController => widget.selectionController;

  AppLocalizations get localizations => AppLocalizations.of(context)!;

  @override
  void initState() {
    super.initState();
    sortDesc = widget.sortDesc ?? true;
    view.addAll(widget.container.source.reversed);
    _viewIds.addAll(view.map((request) => request.requestId));
    selectionListener = MultiSelectListener((items) {
      if (!mounted) {
        return;
      }
      setState(() {});
    });

    widget.selectionController.selectedIds.addListener(selectionListener);
    highlightListener = () {
      //回调时机在高亮设置页面dispose之后。所以需要在下一帧刷新，否则会报错
      WidgetsBinding.instance.addPostFrameCallback((timeStamp) {
        setState(() {});
      });
    };
    KeywordHighlights.addListener(highlightListener);
  }

  @override
  void dispose() {
    widget.selectionController.selectedIds.removeListener(selectionListener);
    KeywordHighlights.removeListener(highlightListener);
    super.dispose();
  }

  /// 按搜索 + AI 过滤重建可见视图（两者共存，互不清除）
  void _rebuildView() {
    var list = widget.container.source.where((it) {
      if (searchModel?.isNotEmpty == true && !searchModel!.filter(it, it.response)) return false;
      return _aiFilter.isVisible(it.requestId);
    }).toList();
    view = Queue.of(sortDesc ? list.reversed : list);
    _viewIds
      ..clear()
      ..addAll(view.map((request) => request.requestId));
    selectionController.prune(_viewIds);
  }

  void _clearAiFilter() {
    setState(() {
      _aiFilter.clear();
      _rebuildView();
    });
    AiCaptureSource.visibleProvider = null;
  }

  ///添加请求
  void add(HttpRequest request) {
    ///过滤
    if (searchModel?.isNotEmpty == true && !searchModel!.filter(request, request.response)) {
      return;
    }
    // AI 过滤中：新抓包未判定，默认隐藏（状态条计数会变，清除过滤查看全部）
    if (!_aiFilter.isVisible(request.requestId)) {
      changeState();
      return;
    }

    if (sortDesc) {
      view.addFirst(request);
    } else {
      view.addLast(request);
    }
    _viewIds.add(request.requestId);

    changeState();
  }

  ///添加响应
  void addResponse(HttpResponse response) {
    final callback = responseCallbacks.remove(response.request?.requestId);
    callback?.call();

    if (searchModel == null || searchModel!.isEmpty || response.request == null) {
      return;
    }

    //搜索视图（AI 过滤隐藏的条目不因响应到达而冒出来）
    if (searchModel?.filter(response.request!, response) == true &&
        callback == null &&
        _aiFilter.isVisible(response.request!.requestId)) {
      if (!_viewIds.contains(response.request!.requestId)) {
        view.addFirst(response.request!);
        _viewIds.add(response.request!.requestId);
        changeState();
      }
    }
  }

  void clean() {
    widget.selectionController.clear();
    setState(() {
      responseCallbacks.clear();
      if (widget.container.source.isEmpty) {
        _aiFilter.clear();
        AiCaptureSource.visibleProvider = null;
      }
      _rebuildView();
    });
  }

  void remove(List<HttpRequest> list) {
    if (list.isEmpty) return;
    final removedRequestIds = list.map((request) => request.requestId).toSet();
    setState(() {
      view.removeWhere((element) => removedRequestIds.contains(element.requestId));
      _viewIds.removeAll(removedRequestIds);
      for (final requestId in removedRequestIds) {
        responseCallbacks.remove(requestId);
      }
    });
    selectionController.prune(_viewIds);
  }

  ///过滤（搜索与 AI 过滤共存：清搜索不清除 AI 过滤）
  void search(SearchModel searchModel) {
    this.searchModel = searchModel;
    _rebuildView();
    changeState();
  }

  Iterable<HttpRequest> currentView() {
    return view;
  }

  void deleteSelected() {
    final selected = selectedRequests();
    if (selected.isEmpty) {
      return;
    }
    showConfirmDialog(context, content: '${localizations.delete} ${selected.length} ${localizations.request}?',
        onConfirm: () {
      final removedRequestIds = selected.map((request) => request.requestId).toSet();
      setState(() {
        view.removeWhere((request) => removedRequestIds.contains(request.requestId));
        responseCallbacks.removeWhere((requestId, _) => removedRequestIds.contains(requestId));
        selectionController.clear();
        widget.onRemove?.call(selected);
      });

      if (mounted) {
        FlutterToastr.show(localizations.deleteSuccess, context);
      }
    });
  }

  List<HttpRequest> selectedRequests() {
    final selectedIds = selectionController.selectedIds.toSet();
    if (selectedIds.isEmpty) {
      return [];
    }

    return view.where((request) => selectedIds.contains(request.requestId)).toList();
  }

  ///全选/取消全选当前视图（含搜索过滤结果）
  void toggleSelectAll() {
    selectionController.toggleSelectAll(view.map((request) => request.requestId));
  }

  void changeState() {
    //防止频繁刷新
    if (!changing) {
      changing = true;
      Future.delayed(const Duration(milliseconds: 350), () {
        setState(() {
          changing = false;
        });
      });
    }
  }

  @override
  bool get wantKeepAlive => true;

  @override
  Widget build(BuildContext context) {
    super.build(context);

    return Obx(() {
      final selectionMode = selectionController.isSelectionMode;

      return Column(children: [
        // AI 一键分析入口（带文字，抓包首页显眼位置；自由输入，无预设指令）
        Container(
          padding: const EdgeInsets.fromLTRB(10, 6, 10, 6),
          child: Row(children: [
            FilledButton.icon(
              onPressed: () => openAiOneTapAnalysis(context, view.toList()),
              icon: const Icon(Icons.auto_awesome, size: 18),
              label: const Text('AI 一键分析'),
              style: FilledButton.styleFrom(
                padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
                visualDensity: VisualDensity.compact,
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: Text(
                _aiFilter.active
                    ? 'AI 过滤中：保留 ${view.length}/共 ${widget.container.source.length} 条（${_aiFilter.instruction}）；多选/AI 带入只作用于可见条目，新抓包默认隐藏'
                    : '打什么分析什么，自动带当前抓包',
                style: Theme.of(context).textTheme.bodySmall,
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
              ),
            ),
            if (_aiFilter.active)
              TextButton.icon(
                onPressed: _clearAiFilter,
                icon: const Icon(Icons.filter_alt_off_outlined, size: 18),
                label: const Text('清除过滤'),
              ),
          ]),
        ),
        if (selectionMode)
          SelectionActionBar(
              selectionController: selectionController,
              onAiBatch: () => openAiBatchAnalysis(context, selectedRequests()),
              onAiCheckin: () => openAiMultiCheckinScript(context, selectedRequests()),
              onRepeat: repeatSelected,
              onExport: exportSelected,
              onDelete: deleteSelected,
              onSelectAll: toggleSelectAll,
              visibleCount: () => view.length),
        Expanded(
            child: Scrollbar(
                controller: PrimaryScrollController.maybeOf(context),
                child: ListView.separated(
                    controller: PrimaryScrollController.maybeOf(context),
                    scrollCacheExtent: ScrollCacheExtent.viewport(2.0),
                    separatorBuilder: (context, index) =>
                        Divider(thickness: 0.2, height: 0, color: Theme.of(context).dividerColor),
                    itemCount: view.length,
                    itemBuilder: (context, index) {
                      // 安全边界检查：防止 view 数据变化时索引越界
                      if (index >= view.length) {
                        return const SizedBox.shrink();
                      }
                      final request = view.elementAt(index);
                      final requestId = request.requestId;

                      return RequestRow(
                          key: ValueKey(requestId),
                          index: sortDesc ? view.length - index : index,
                          request: request,
                          proxyServer: widget.proxyServer,
                          displayDomain: widget.displayDomain,
                          selectionController: selectionController,
                          selectionHandlers: RequestSelectionHandlers(
                              onDeleteSelected: deleteSelected,
                              onExportSelected: exportSelected,
                              onRepeatSelected: repeatSelected,
                              onAiBatchSelected: () => openAiBatchAnalysis(context, selectedRequests()),
                              onAiScriptSelected: () => openAiBatchScript(context, selectedRequests()),
                              onAiCheckinSelected: () => openAiMultiCheckinScript(context, selectedRequests())),
                          onMount: (callback) => responseCallbacks[requestId] = callback,
                          onUnmount: () => responseCallbacks.remove(requestId),
                          onRemove: (item) {
                            setState(() {
                              view.remove(item);
                              responseCallbacks.remove(requestId);
                            });
                            selectionController.remove(item.requestId);
                            widget.onRemove?.call([item]);
                          });
                    })))
      ]);
    });
  }

  void scrollToTop() {
    PrimaryScrollController.maybeOf(context)
        ?.animateTo(0, duration: const Duration(milliseconds: 300), curve: Curves.ease);
  }

  ///排序
  void sort(bool desc) {
    if (sortDesc == desc) {
      return;
    }

    sortDesc = desc;
    setState(() {
      view = Queue.of(view.toList().reversed);
    });
  }

  void exportSelected() {
    final selected = selectedRequests();
    if (selected.isEmpty) {
      return;
    }

    final folderName = 'proxypin_export_${DateTime.now().dateFormat()}';
    showExportDialog(context, selected, folderName, onExportSuccess: () {
      selectionController.clear();
    });
  }

  void repeatSelected() {
    final selected = selectedRequests();
    if (selected.isEmpty) {
      return;
    }

    _repeatRequests(selected);
  }

  Future<void> _repeatRequests(List<HttpRequest> requests) async {
    final proxyServer = widget.proxyServer;
    selectionController.clear();
    for (final request in requests) {
      final httpRequest = request.copy(uri: request.requestUrl);
      final proxyInfo = proxyServer.isRunning ? ProxyInfo.of('127.0.0.1', proxyServer.port) : null;
      try {
        await HttpClients.proxyRequest(httpRequest, proxyInfo: proxyInfo, timeout: const Duration(seconds: 3));
        if (mounted) {
          FlutterToastr.show(localizations.reSendRequest, rootNavigator: true, context);
        }
      } catch (e) {
        if (mounted) {
          FlutterToastr.show('${localizations.fail} $e', rootNavigator: true, context);
        }
      }
    }
  }
}
