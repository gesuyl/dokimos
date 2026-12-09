// dokimos-pref — merge keys into a preferences plist without clobbering the
// rest. The guest ships no `defaults`/`plutil`, and golden config must not wipe
// the user's other settings.
//
//   dokimos-pref merge <plist-path> key:type:value [key:type:value ...]
//   type is bool | int | float | string
#import <Foundation/Foundation.h>

#include <stdio.h>
#include <string.h>

static id value_for(NSString *type, NSString *raw) {
  if ([type isEqualToString:@"bool"]) {
    return @([raw boolValue] || [raw isEqualToString:@"1"] || [raw isEqualToString:@"true"]);
  }
  if ([type isEqualToString:@"int"]) return @([raw intValue]);
  if ([type isEqualToString:@"float"]) return @([raw doubleValue]);
  if ([type isEqualToString:@"string"]) return raw;
  return nil;
}

int main(int argc, char **argv) {
  @autoreleasepool {
    if (argc < 4 || strcmp(argv[1], "merge") != 0) {
      fprintf(stderr, "usage: dokimos-pref merge <plist> key:type:value ...\n");
      return 2;
    }
    NSString *path = @(argv[2]);
    NSMutableDictionary *dict = [NSMutableDictionary dictionary];
    NSDictionary *existing = [NSDictionary dictionaryWithContentsOfFile:path];
    if (existing != nil) [dict addEntriesFromDictionary:existing];

    for (int i = 3; i < argc; i++) {
      NSArray<NSString *> *parts = [@(argv[i]) componentsSeparatedByString:@":"];
      if (parts.count != 3) {
        fprintf(stderr, "dokimos-pref: bad spec %s\n", argv[i]);
        return 2;
      }
      id value = value_for(parts[1], parts[2]);
      if (value == nil) {
        fprintf(stderr, "dokimos-pref: bad type in %s\n", argv[i]);
        return 2;
      }
      dict[parts[0]] = value;
    }

    NSData *data = [NSPropertyListSerialization dataWithPropertyList:dict
                                                              format:NSPropertyListBinaryFormat_v1_0
                                                             options:0
                                                               error:nil];
    if (data == nil || ![data writeToFile:path atomically:YES]) {
      fprintf(stderr, "dokimos-pref: could not write %s\n", argv[2]);
      return 1;
    }
    return 0;
  }
}
