#pragma once

#include <fwpmu.h>
#include <QUuid>
#include <QScopeGuard>

// Separate dynamic session. A crash closes the engine handle and removes all
// filters. Transport-layer blocks also cover sockets opened before connection.
class PortableDnsGuard {
 public:
  PortableDnsGuard() = default;
  PortableDnsGuard(const PortableDnsGuard&) = delete;
  PortableDnsGuard& operator=(const PortableDnsGuard&) = delete;
  ~PortableDnsGuard() { reset(); }

  void reset() {
    if (engine) FwpmEngineClose0(engine);
    engine = nullptr;
  }

  DWORD start(UINT64 luid) {
    reset();
    FWPM_SESSION0 session{};
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.txnWaitTimeoutInMSec = 2000;
    DWORD result = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine);
    if (result) return result;
    auto close = qScopeGuard([this] { reset(); });
    result = FwpmTransactionBegin0(engine, 0);
    if (result) return result;
    auto abort = qScopeGuard([this] { FwpmTransactionAbort0(engine); });
    FWPM_SUBLAYER0 layer{};
    layer.subLayerKey = QUuid::createUuid();
    layer.weight = 0xffff;
    layer.displayData.name = const_cast<PWSTR>(L"AmneziaPortable tunnel DNS");
    result = FwpmSubLayerAdd0(engine, &layer, nullptr);
    if (result) return result;
    for (const auto& key : {FWPM_LAYER_OUTBOUND_TRANSPORT_V4, FWPM_LAYER_OUTBOUND_TRANSPORT_V6}) {
      for (auto protocol : {IPPROTO_UDP, IPPROTO_TCP}) {
        FWPM_FILTER_CONDITION0 conditions[3]{};
        conditions[0].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
        conditions[0].matchType = FWP_MATCH_EQUAL;
        conditions[0].conditionValue.type = FWP_UINT8;
        conditions[0].conditionValue.uint8 = UINT8(protocol);
        conditions[1].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
        conditions[1].matchType = FWP_MATCH_EQUAL;
        conditions[1].conditionValue.type = FWP_UINT16;
        conditions[1].conditionValue.uint16 = 53;
        conditions[2].fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
        conditions[2].matchType = FWP_MATCH_NOT_EQUAL;
        conditions[2].conditionValue.type = FWP_UINT64;
        conditions[2].conditionValue.uint64 = &luid;
        FWPM_FILTER0 filter{};
        filter.displayData.name = layer.displayData.name;
        filter.layerKey = key;
        filter.subLayerKey = layer.subLayerKey;
        filter.action.type = FWP_ACTION_BLOCK;
        filter.filterCondition = conditions;
        filter.numFilterConditions = 3;
        result = FwpmFilterAdd0(engine, &filter, nullptr, nullptr);
        if (result) return result;
      }
    }
    result = FwpmTransactionCommit0(engine);
    if (result) return result;
    abort.dismiss();
    close.dismiss();
    return ERROR_SUCCESS;
  }

 private:
  HANDLE engine = nullptr;
};
