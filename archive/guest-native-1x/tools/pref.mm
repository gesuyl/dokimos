// dokimos-pref — set preference keys through cfprefsd, as the `mobile` user.
//
// Editing a preference plist file directly leaves cfprefsd holding the old
// values (the OS reads its own cache), which makes raw writes silently inert.
// This goes through CFPreferences, and drops root -> mobile first so the write
// lands in the user domain the readers actually use.
//
//   dokimos-pref set <domain> key:type:value [key:type:value ...]
//   type is bool | int | float | string
#import <Foundation/Foundation.h>

#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void run_as_mobile(void) {
  if (geteuid() != 0) return;
  struct passwd *pw = getpwnam("mobile");
  if (pw == NULL) return;
  setgid(pw->pw_gid);
  setuid(pw->pw_uid);
}

static id coerce(NSString *type, NSString *raw) {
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
    if (argc < 4 || strcmp(argv[1], "set") != 0) {
      fprintf(stderr, "usage: dokimos-pref set <domain> key:type:value ...\n");
      return 2;
    }
    NSString *domain = @(argv[2]);
    run_as_mobile();

    for (int i = 3; i < argc; i++) {
      NSArray<NSString *> *parts = [@(argv[i]) componentsSeparatedByString:@":"];
      if (parts.count != 3) {
        fprintf(stderr, "dokimos-pref: bad spec %s\n", argv[i]);
        return 2;
      }
      id value = coerce(parts[1], parts[2]);
      if (value == nil) {
        fprintf(stderr, "dokimos-pref: bad type in %s\n", argv[i]);
        return 2;
      }
      CFPreferencesSetValue((CFStringRef)parts[0], (CFPropertyListRef)value,
                            (CFStringRef)domain, kCFPreferencesCurrentUser,
                            kCFPreferencesAnyHost);
    }
    CFPreferencesAppSynchronize((CFStringRef)domain);
    return 0;
  }
}
