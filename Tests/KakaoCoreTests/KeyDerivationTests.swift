import Testing
@testable import KakaoCore

@Test func testHashedDeviceUUID() {
    // Verify the hashing function produces consistent output
    let result1 = KeyDerivation.hashedDeviceUUID("TEST-UUID-1234")
    let result2 = KeyDerivation.hashedDeviceUUID("TEST-UUID-1234")
    #expect(result1 == result2, "Same input should produce same output")
    #expect(!result1.isEmpty, "Output should not be empty")
}

@Test func testDatabaseNameDeterministic() {
    let name1 = KeyDerivation.databaseName(userId: 12345, uuid: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")
    let name2 = KeyDerivation.databaseName(userId: 12345, uuid: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")
    #expect(name1 == name2, "Same inputs should produce same database name")
    #expect(name1.count == 78, "Database name should be 78 characters")
}

@Test func testSecureKeyDeterministic() {
    let key1 = KeyDerivation.secureKey(userId: 12345, uuid: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")
    let key2 = KeyDerivation.secureKey(userId: 12345, uuid: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")
    #expect(key1 == key2, "Same inputs should produce same key")
    #expect(!key1.isEmpty, "Key should not be empty")
}

@Test func testDifferentUsersGetDifferentKeys() {
    let uuid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
    let key1 = KeyDerivation.secureKey(userId: 11111, uuid: uuid)
    let key2 = KeyDerivation.secureKey(userId: 22222, uuid: uuid)
    #expect(key1 != key2, "Different user IDs should produce different keys")
}

@Test func testActiveAccountHashIgnoresNonNumericKeys() {
    let empty = "31bca02094eb78126a517b206a88c73cfa9ec6f704c7030d18212cace820f025f00bf0ea68dbf3f3a5436ca63b53bf7bf80ad8d5de7d8359d0b7fed9dbc3ab99"
    let me = String(repeating: "a", count: 128)
    // Data-valued keys share the active hash; they must not hide the numeric ones,
    // whatever order the dictionary happens to iterate in.
    let plist: [String: Any] = [
        "GETCONFETC:\(me)": Data([1, 2, 3]),
        "GETCONFWIFI:\(me)": Data([4, 5]),
        "GETCONFREVISON:\(me)": 200,
        "GETCONFREVISON:\(empty)": 0,
        "GETCONFETC:\(empty)": Data([6]),
    ]
    #expect(DeviceInfo.activeAccountHash(from: plist) == me)
}

@Test func testActiveAccountHashNilWhenAllZero() {
    let other = String(repeating: "b", count: 128)
    let plist: [String: Any] = [
        "GETCONFETC:\(other)": Data([1]),
        "GETCONFREVISON:\(other)": 0,
    ]
    #expect(DeviceInfo.activeAccountHash(from: plist) == nil)
}
