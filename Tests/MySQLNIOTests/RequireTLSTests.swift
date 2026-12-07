import Logging
import NIOConcurrencyHelpers
import NIOCore
import NIOEmbedded
import NIOPosix
import NIOSSL
import Testing
@testable import MySQLNIO

/// Tests for `requireTLS`. None of them needs a MySQL server: the server greeting is built by hand.
@Suite struct RequireTLSTests {
    @Test func serverWithoutSSLFailsBeforeWritingAnything() throws {
        let (channel, done) = try Self.makeChannel(tlsConfiguration: .makeClientConfiguration(), requireTLS: true)
        try channel.writeInbound(Self.greeting(offersSSL: false))

        Self.expectSecureConnectionRequired(done)
        #expect(try channel.readOutbound(as: ByteBuffer.self) == nil)
    }

    @Test func missingTLSConfigurationFailsBeforeWritingAnything() throws {
        let (channel, done) = try Self.makeChannel(tlsConfiguration: nil, requireTLS: true)
        try channel.writeInbound(Self.greeting(offersSSL: true))

        Self.expectSecureConnectionRequired(done)
        #expect(try channel.readOutbound(as: ByteBuffer.self) == nil)
    }

    @Test func serverWithSSLReceivesTheSSLRequest() throws {
        let (channel, _) = try Self.makeChannel(tlsConfiguration: .makeClientConfiguration(), requireTLS: true)
        try channel.writeInbound(Self.greeting(offersSSL: true))

        var packet = try #require(try channel.readOutbound(as: ByteBuffer.self))
        let length = packet.readInteger(endianness: .little, as: UInt16.self)
        packet.moveReaderIndex(forwardBy: 2) // upper byte of the length and the sequence ID
        let capabilities = try #require(packet.readInteger(endianness: .little, as: UInt32.self).map(UInt64.init))
        #expect(length == 32)
        #expect(capabilities & MySQLProtocol.CapabilityFlags.CLIENT_SSL.rawValue != 0)
    }

    @Test func defaultStillContinuesInPlaintext() throws {
        let (channel, _) = try Self.makeChannel(tlsConfiguration: .makeClientConfiguration(), requireTLS: false)
        try channel.writeInbound(Self.greeting(offersSSL: false))

        let packet = try #require(try channel.readOutbound(as: ByteBuffer.self))
        let payload = String(decoding: packet.readableBytesView, as: UTF8.self)
        #expect(payload.contains(Self.username))
    }

    @Test func connectFailsWithoutSendingTheHandshakeResponse() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        let received = NIOLockedValueBox(ByteBuffer())
        let clientClosed = group.next().makePromise(of: Void.self)
        // Fail instead of waiting forever if the client never closes the connection.
        // A promise that is already completed ignores the later failure.
        clientClosed.futureResult.eventLoop.scheduleTask(in: .seconds(5)) {
            clientClosed.fail(ChannelError.connectTimeout(.seconds(5)))
        }
        let server = try await ServerBootstrap(group: group)
            .childChannelInitializer { channel in
                channel.eventLoop.makeCompletedFuture {
                    try channel.pipeline.syncOperations.addHandler(GreetingServer(received: received, closed: clientClosed))
                }
            }
            .bind(host: "127.0.0.1", port: 0)
            .get()
        let address = try #require(server.localAddress)

        await #expect {
            _ = try await MySQLConnection.connect(
                to: address,
                username: Self.username,
                database: "test",
                password: "secret",
                tlsConfiguration: .makeClientConfiguration(),
                requireTLS: true,
                on: group.next()
            ).get()
        } throws: { error in
            if case .secureConnectionRequired = error as? MySQLError { return true }
            return false
        }

        // Wait until the server has seen the client close the connection, so that everything it sent was read.
        try await clientClosed.futureResult.get()
        try await server.close()
        try await group.shutdownGracefully()
        // Closing the channel sends COM_QUIT; nothing else may reach the server.
        let bytes = received.withLockedValue { Array($0.readableBytesView) }
        #expect(bytes.isEmpty || bytes == Self.comQuit)
    }

    private static let username = "require-tls-user"
    /// COM_QUIT with its packet header (length 1, sequence ID 0).
    private static let comQuit: [UInt8] = [0x01, 0x00, 0x00, 0x00, 0x01]

    private static func makeChannel(
        tlsConfiguration: TLSConfiguration?,
        requireTLS: Bool
    ) throws -> (EmbeddedChannel, EventLoopFuture<Void>) {
        let channel = EmbeddedChannel()
        let done = channel.eventLoop.makePromise(of: Void.self)
        let sequence = MySQLPacketSequence()
        let logger = Logger(label: "RequireTLSTests")
        try channel.pipeline.syncOperations.addHandlers([
            ByteToMessageHandler(MySQLPacketDecoder(sequence: sequence, logger: logger)),
            MessageToByteHandler(MySQLPacketEncoder(sequence: sequence, logger: logger)),
            MySQLConnectionHandler(
                logger: logger,
                state: .handshake(.init(
                    username: Self.username,
                    database: "test",
                    password: "secret",
                    tlsConfiguration: tlsConfiguration,
                    serverHostname: nil,
                    requireTLS: requireTLS,
                    done: done
                )),
                sequence: sequence
            ),
        ])
        return (channel, done.futureResult)
    }

    /// Checks the result without waiting, because an `EmbeddedChannel` completes the handshake synchronously
    /// and a handshake that does not fail would otherwise wait forever.
    private static func expectSecureConnectionRequired(_ done: EventLoopFuture<Void>) {
        let result = NIOLockedValueBox<Result<Void, any Error>?>(nil)
        done.whenComplete { completed in result.withLockedValue { $0 = completed } }
        guard case .failure(let error) = result.withLockedValue({ $0 }) else {
            Issue.record("The handshake did not fail")
            return
        }
        guard case .secureConnectionRequired = error as? MySQLError else {
            Issue.record("Unexpected error: \(error)")
            return
        }
    }

    /// A HandshakeV10 packet (with the packet header) for `mysql_native_password`.
    static func greeting(offersSSL: Bool) -> ByteBuffer {
        var capabilities: MySQLProtocol.CapabilityFlags = [
            .CLIENT_LONG_PASSWORD, .CLIENT_PROTOCOL_41, .CLIENT_SECURE_CONNECTION, .CLIENT_PLUGIN_AUTH,
        ]
        if offersSSL {
            capabilities.insert(.CLIENT_SSL)
        }
        var payload = ByteBuffer()
        payload.writeInteger(UInt8(10)) // protocol version
        payload.writeString("8.0.0-test")
        payload.writeInteger(UInt8(0))
        payload.writeInteger(UInt32(1), endianness: .little) // connection ID
        payload.writeRepeatingByte(0x61, count: 8) // auth plugin data, part 1
        payload.writeInteger(UInt8(0)) // filler
        payload.writeInteger(UInt16(truncatingIfNeeded: capabilities.rawValue), endianness: .little)
        payload.writeInteger(MySQLProtocol.CharacterSet.utf8mb4.rawValue)
        payload.writeInteger(UInt16(0x0002), endianness: .little) // status flags
        payload.writeInteger(UInt16(truncatingIfNeeded: capabilities.rawValue >> 16), endianness: .little)
        payload.writeInteger(UInt8(21)) // length of the auth plugin data
        payload.writeRepeatingByte(0, count: 10) // reserved
        payload.writeRepeatingByte(0x62, count: 12) // auth plugin data, part 2
        payload.writeInteger(UInt8(0))
        payload.writeString("mysql_native_password")
        payload.writeInteger(UInt8(0))

        var packet = ByteBuffer()
        packet.writeInteger(UInt16(payload.readableBytes), endianness: .little)
        packet.writeInteger(UInt8(0)) // upper byte of the length
        packet.writeInteger(UInt8(0)) // sequence ID
        packet.writeBuffer(&payload)
        return packet
    }
}

/// Sends a greeting without `CLIENT_SSL` and records everything the client sends.
/// Answers the first data with an ERR packet, so that a client which answers the greeting fails instead of
/// waiting for a reply (closing the connection during the handshake does not fail `connect`).
private final class GreetingServer: ChannelInboundHandler, Sendable {
    typealias InboundIn = ByteBuffer

    let received: NIOLockedValueBox<ByteBuffer>
    let closed: EventLoopPromise<Void>

    init(received: NIOLockedValueBox<ByteBuffer>, closed: EventLoopPromise<Void>) {
        self.received = received
        self.closed = closed
    }

    func channelInactive(context: ChannelHandlerContext) {
        self.closed.succeed()
    }

    func channelActive(context: ChannelHandlerContext) {
        context.writeAndFlush(NIOAny(RequireTLSTests.greeting(offersSSL: false)), promise: nil)
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        var buffer = Self.unwrapInboundIn(data)
        let isFirstData = self.received.withLockedValue { received in
            let isEmpty = received.readableBytes == 0
            received.writeBuffer(&buffer)
            return isEmpty
        }
        if isFirstData {
            context.writeAndFlush(NIOAny(Self.accessDenied), promise: nil)
        }
    }

    /// An ERR packet (sequence ID 2) for error 1045.
    private static var accessDenied: ByteBuffer {
        var payload = ByteBuffer()
        payload.writeInteger(UInt8(0xFF))
        payload.writeInteger(UInt16(1045), endianness: .little)
        payload.writeString("#28000Access denied")
        var packet = ByteBuffer()
        packet.writeInteger(UInt16(payload.readableBytes), endianness: .little)
        packet.writeInteger(UInt8(0)) // upper byte of the length
        packet.writeInteger(UInt8(2)) // sequence ID
        packet.writeBuffer(&payload)
        return packet
    }
}
