import QtQuick
import QtQuick.Layouts
import QtQuick.Dialogs
import Style 1.0

import "../Controls2"
import "../Controls2/TextTypes"

ColumnLayout {
    id: root

    readonly property var sync: RouteSyncController
    readonly property var config: sync.options
    spacing: 8

    function apply(changes) {
        const next = Object.assign({}, config, changes)
        sync.configure(next.enabled, next.folder, next.interval, next.lib, next.wizard)
    }

    Connections {
        target: root.sync

        function onCompleted(success) {
            if (success)
                PageController.showNotificationMessage(qsTr("Lists updated"))
            else
                PageController.showErrorMessage(qsTr("Could not update lists. Check the folder and internet connection."))
        }
    }

    FolderDialog {
        id: folderDialog
        property bool enableAfterSelection: false

        title: qsTr("List folder")
        onAccepted: root.apply({ folder: selectedFolder, enabled: enableAfterSelection || root.config.enabled })
    }

    ListItemType {
        Layout.fillWidth: true
        enabled: !root.sync.busy
        text: qsTr("Automatic list updates")
        onClicked: autoSwitch.requestChange()

        SwitchType {
            id: autoSwitch

            checked: root.config.enabled
            function requestChange() {
                if (!root.config.enabled && !root.config.path) {
                    folderDialog.enableAfterSelection = true
                    folderDialog.open()
                } else {
                    root.apply({ enabled: !root.config.enabled })
                }
                checked = Qt.binding(function() { return root.config.enabled })
            }
            onToggled: requestChange()
        }
    }

    ColumnLayout {
        Layout.fillWidth: true
        enabled: !root.sync.busy
        spacing: 8

        ListItemType {
            Layout.fillWidth: true
            text: qsTr("List folder")
            subtitle: root.config.path
            onClicked: {
                folderDialog.enableAfterSelection = false
                folderDialog.currentFolder = root.config.folder
                folderDialog.open()
            }
        }

        RowLayout {
            Layout.fillWidth: true

            CheckBoxType {
                Layout.fillWidth: true
                text: "lib4u"
                checked: root.config.lib
                enabled: root.config.wizard
                onToggled: root.apply({ lib: checked })
            }

            CheckBoxType {
                Layout.fillWidth: true
                text: "w1zardz"
                checked: root.config.wizard
                enabled: root.config.lib
                onToggled: root.apply({ wizard: checked })
            }
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 12

            TextFieldType {
                objectName: "updateHours"
                Layout.preferredWidth: 136
                textField.text: root.config.interval.toString()
                textField.maximumLength: 7
                textField.inputMethodHints: Qt.ImhDigitsOnly
                textField.validator: IntValidator { bottom: 1; top: 2500000 }
                textField.onActiveFocusChanged: {
                    if (!textField.activeFocus) {
                        const value = Number(textField.text)
                        if (textField.acceptableInput && value !== root.config.interval)
                            root.apply({ interval: value })
                        textField.text = Qt.binding(function() { return root.config.interval.toString() })
                    }
                }
                textField.onAccepted: textField.focus = false
            }

            BodyTextType {
                Layout.fillWidth: true
                text: qsTr("Hours")
            }
        }

        ColumnLayout {
            Layout.fillWidth: true
            spacing: 0
            visible: root.config.last !== ""

            BodyTextType {
                Layout.fillWidth: true
                text: qsTr("Updated %1").arg(root.config.last)
            }

            BodyTextType {
                objectName: "routeSummary"
                Layout.fillWidth: true
                textFormat: Text.StyledText
                text: {
                    const parts = [qsTr("Routes %1").arg(Number(root.config.count).toLocaleString(Qt.locale(), "f", 0))]
                    const added = root.config.added
                    const removed = root.config.removed
                    if (added === 0 && removed === 0)
                        parts.push(qsTr("No changes"))
                    if (added > 0)
                        parts.push("<font color='" + AmneziaStyle.color.statusSuccess + "'>+" + added + "</font>")
                    if (removed > 0)
                        parts.push("<font color='" + AmneziaStyle.color.statusDestructive + "'>−" + removed + "</font>")
                    return parts.join(" · ")
                }
            }
        }

        ButtonType {
            Layout.fillWidth: true
            enabled: root.config.path !== ""
            text: qsTr("Update now")
            variant: ButtonType.Secondary
            size: ButtonType.Medium
            loading: root.sync.busy
            onClicked: root.sync.updateNow()
        }
    }
}
