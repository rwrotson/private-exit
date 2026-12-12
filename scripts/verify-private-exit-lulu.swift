import Foundation

// Read-only compatibility check against the native decoder used by LuLu.
@objc(Rule) final class Rule: NSObject, NSSecureCoding {
    static var supportsSecureCoding: Bool { true }
    var key: NSString?
    var uuid: NSString?
    var path: NSString?
    var name: NSString?
    var endpointAddr: NSString?
    var endpointPort: NSString?
    var type: NSNumber?
    var scope: NSNumber?
    var action: NSNumber?

    required init?(coder: NSCoder) {
        key = coder.decodeObject(of: NSString.self, forKey: "key")
        uuid = coder.decodeObject(of: NSString.self, forKey: "uuid")
        path = coder.decodeObject(of: NSString.self, forKey: "path")
        name = coder.decodeObject(of: NSString.self, forKey: "name")
        endpointAddr = coder.decodeObject(of: NSString.self, forKey: "endpointAddr")
        endpointPort = coder.decodeObject(of: NSString.self, forKey: "endpointPort")
        type = coder.decodeObject(of: NSNumber.self, forKey: "type")
        scope = coder.decodeObject(of: NSNumber.self, forKey: "scope")
        action = coder.decodeObject(of: NSNumber.self, forKey: "action")
        super.init()
    }

    func encode(with coder: NSCoder) {}
}

guard CommandLine.arguments.count == 2 else {
    fputs("Usage: swift verify-private-exit-lulu.swift RULES.plist\n", stderr)
    exit(2)
}
do {
    let data = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
    let classes: [AnyClass] = [NSDictionary.self, NSMutableDictionary.self, NSArray.self,
                               NSMutableArray.self, NSString.self, NSNumber.self,
                               NSMutableSet.self, NSDate.self, Rule.self]
    guard let archive = try NSKeyedUnarchiver.unarchivedObject(ofClasses: classes, from: data) as? NSDictionary else {
        throw NSError(domain: "LuLuVerifier", code: 1)
    }
    let count = archive.allValues.reduce(0) { count, value in
        count + (((value as? NSDictionary)?["rules"] as? NSArray)?.count ?? 0)
    }
    print("Native LuLu archive decoder accepted \(archive.count) identities and \(count) rules")
} catch {
    fputs("Native LuLu archive decode failed: \(error)\n", stderr)
    exit(1)
}
