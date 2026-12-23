#ifdef _WIN32
    #include <winsock2.h>
    #include <iphlpapi.h>
    #include <windows.h>
#endif
#include "ipcserverprocess.h"
#include "ipc.h"
#include <QProcess>

#ifndef Q_OS_IOS

IpcServerProcess::IpcServerProcess(QObject *parent) :
    IpcProcessInterfaceSource(parent),
    m_process(QSharedPointer<QProcess>(new QProcess()))
{
    connect(m_process.data(), &QProcess::errorOccurred, this, &IpcServerProcess::errorOccurred);
    connect(m_process.data(), QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), this, &IpcServerProcess::finished);
    connect(m_process.data(), &QProcess::readyRead, this, &IpcServerProcess::readyRead);
    connect(m_process.data(), &QProcess::readyReadStandardError, this, &IpcServerProcess::readyReadStandardError);
    connect(m_process.data(), &QProcess::readyReadStandardOutput, this, &IpcServerProcess::readyReadStandardOutput);
    connect(m_process.data(), &QProcess::started, this, &IpcServerProcess::started);
    connect(m_process.data(), &QProcess::stateChanged, this, &IpcServerProcess::stateChanged);

    connect(m_process.data(), &QProcess::errorOccurred, [&](QProcess::ProcessError error){
        qDebug() << "IpcServerProcess errorOccurred " << error;
    });

}

IpcServerProcess::~IpcServerProcess()
{
#ifdef Q_OS_WIN
    stopTunnel();
#endif
    qDebug() << "IpcServerProcess::~IpcServerProcess";
}

#ifdef Q_OS_WIN
bool IpcServerProcess::ownsTun(const QString &name) const
{
    return !name.isEmpty() && name == m_tunName && m_child && WaitForSingleObject(m_child, 0) == WAIT_TIMEOUT;
}

void IpcServerProcess::stopTunnel()
{
    m_tunName.clear();
    if (m_job) {
        CloseHandle(m_job);
        m_job = nullptr;
    }
    if (m_child) {
        CloseHandle(m_child);
        m_child = nullptr;
    }
    if (m_program == amnezia::PermittedProcess::Tun2Socks && m_process->state() != QProcess::NotRunning) {
        m_process->kill();
        if (!m_process->waitForFinished(1500))
            qWarning() << "Timed out stopping owned tun2socks";
    }
}
#endif

void IpcServerProcess::start()
{
    if (m_process->program().isEmpty()) {
        qDebug() << "IpcServerProcess failed to start, program is empty";
    }

#ifdef Q_OS_WIN
    if (m_program == amnezia::PermittedProcess::Tun2Socks) {
        if (m_child || m_process->state() != QProcess::NotRunning)
            return;
        const auto args = m_process->arguments();
        const int device = args.indexOf("-device");
        const QString alias = args.value(device + 1).mid(6);
        NET_LUID prior{};
        if (device < 0 || args.count("-device") != 1 || !alias.startsWith("amn-")
            || QUuid::fromString(alias.mid(4)).isNull()
            || ConvertInterfaceAliasToLuid(reinterpret_cast<const wchar_t *>(alias.utf16()), &prior) == NO_ERROR) {
            qCritical() << "TUN alias unavailable";
            emit errorOccurred(QProcess::FailedToStart);
            return;
        }
        m_job = CreateJobObjectW(nullptr, nullptr);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!m_job || !SetInformationJobObject(m_job, JobObjectExtendedLimitInformation, &limits, sizeof(limits))) {
            qCritical() << "TUN job creation failed" << GetLastError();
            stopTunnel();
            emit errorOccurred(QProcess::FailedToStart);
            return;
        }
        m_process->start();
        if (!m_process->waitForStarted(3000)) {
            stopTunnel();
            return;
        }
        m_child = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE | SYNCHRONIZE, FALSE, DWORD(m_process->processId()));
        if (!m_child || !AssignProcessToJobObject(m_job, m_child)) {
            qCritical() << "TUN job assignment failed" << GetLastError();
            stopTunnel();
            emit errorOccurred(QProcess::FailedToStart);
            return;
        }
        m_tunName = alias;
        return;
    }
#else
    Utils::killProcessByName(m_process->program());
#endif
    m_process->start();
    qDebug() << "IpcServerProcess started" << m_program;

    m_process->waitForStarted();
}

void IpcServerProcess::terminate() {
    m_process->terminate();
}

void IpcServerProcess::kill() {
#ifdef Q_OS_WIN
    if (m_job) {
        stopTunnel();
        return;
    }
#endif
    m_process->kill();
}

void IpcServerProcess::close()
{
    m_process->close();
}

void IpcServerProcess::setArguments(const QStringList &arguments)
{
    m_process->setArguments(amnezia::sanitizeArguments(m_program, arguments));
}

void IpcServerProcess::setInputChannelMode(QProcess::InputChannelMode mode)
{
     m_process->setInputChannelMode(mode);
}

void IpcServerProcess::setNativeArguments(const QString &arguments)
{
#ifdef Q_OS_WIN
    if (m_program != amnezia::PermittedProcess::Tun2Socks)
        m_process->setNativeArguments(arguments);
#endif
}

void IpcServerProcess::setProcessChannelMode(QProcess::ProcessChannelMode mode)
{
    m_process->setProcessChannelMode(mode);
}

void IpcServerProcess::setProgram(int programId)
{
    Q_ASSERT(programId > static_cast<int>(amnezia::PermittedProcess::Invalid) &&
             programId < static_cast<int>(amnezia::PermittedProcess::PermittedProcessCount));
#ifdef Q_OS_WIN
    if (m_job) return;
    m_process->setNativeArguments({});
#endif
    m_program = static_cast<amnezia::PermittedProcess>(programId);
    m_process->setProgram(amnezia::permittedProcessPath(m_program));
#ifdef Q_OS_WIN
    if (isTunnel()) m_process->setArguments({});
#endif
}

void IpcServerProcess::setWorkingDirectory(const QString &dir)
{
    m_process->setWorkingDirectory(dir);
}

QByteArray IpcServerProcess::readAll()
{
    return m_process->readAll();
}

QByteArray IpcServerProcess::readAllStandardError()
{
    return m_process->readAllStandardError();
}

QByteArray IpcServerProcess::readAllStandardOutput()
{
    return m_process->readAllStandardOutput();
}

bool IpcServerProcess::waitForStarted() {
    return m_process->waitForStarted();
}

bool IpcServerProcess::waitForStarted(int msecs) {
    return m_process->waitForStarted(msecs);
}

bool IpcServerProcess::waitForFinished() {
    return m_process->waitForFinished();
}

bool IpcServerProcess::waitForFinished(int msecs) {
    return m_process->waitForFinished(msecs);
}

#endif
