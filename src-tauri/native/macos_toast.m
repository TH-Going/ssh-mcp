#import <Foundation/Foundation.h>
#import <UserNotifications/UserNotifications.h>
#include <stdbool.h>
#include <stdint.h>

typedef void (*SshMcpToastActionCallback)(int32_t action_kind, const char *approval_id);

static const int32_t ACTION_APPROVE = 1;
static const int32_t ACTION_REJECT = 2;
static const int32_t ACTION_OPEN_APPROVAL = 3;
static const int32_t ACTION_OPEN_CONSOLE = 4;

static NSString *const kApprovalCategoryId = @"SSH_MCP_APPROVAL";
static NSString *const kApproveActionId = @"SSH_MCP_ACTION_APPROVE";
static NSString *const kRejectActionId = @"SSH_MCP_ACTION_REJECT";
static NSString *const kApprovalIdKey = @"approval_id";

static SshMcpToastActionCallback g_callback = NULL;
static bool g_initialized = false;

static NSString *safe_nsstring(const char *raw) {
    if (raw == NULL) {
        return @"";
    }
    NSString *s = [NSString stringWithUTF8String:raw];
    return s != nil ? s : @"";
}

@interface SshMcpNotificationDelegate : NSObject <UNUserNotificationCenterDelegate>
@end

@implementation SshMcpNotificationDelegate

- (void)userNotificationCenter:(UNUserNotificationCenter *)center
       willPresentNotification:(UNNotification *)notification
         withCompletionHandler:
             (void (^)(UNNotificationPresentationOptions options))completionHandler {
    (void)center;
    (void)notification;
    NSOperatingSystemVersion macos11 = {11, 0, 0};
    if ([[NSProcessInfo processInfo] isOperatingSystemAtLeastVersion:macos11]) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunguarded-availability-new"
        completionHandler(UNNotificationPresentationOptionBanner |
                          UNNotificationPresentationOptionList |
                          UNNotificationPresentationOptionSound);
#pragma clang diagnostic pop
    } else {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        completionHandler(UNNotificationPresentationOptionAlert |
                          UNNotificationPresentationOptionSound);
#pragma clang diagnostic pop
    }
}

- (void)userNotificationCenter:(UNUserNotificationCenter *)center
didReceiveNotificationResponse:(UNNotificationResponse *)response
         withCompletionHandler:(void (^)(void))completionHandler {
    (void)center;
    @try {
        SshMcpToastActionCallback cb = g_callback;
        if (cb != NULL) {
            NSString *actionId = response.actionIdentifier ?: @"";
            NSDictionary *userInfo = response.notification.request.content.userInfo;
            NSString *approvalId = nil;
            id rawId = userInfo[kApprovalIdKey];
            if ([rawId isKindOfClass:[NSString class]]) {
                approvalId = (NSString *)rawId;
            }
            const char *idUtf8 = (approvalId != nil && approvalId.length > 0)
                                     ? [approvalId UTF8String]
                                     : "";

            if ([actionId isEqualToString:kApproveActionId] && approvalId.length > 0) {
                cb(ACTION_APPROVE, idUtf8);
            } else if ([actionId isEqualToString:kRejectActionId] && approvalId.length > 0) {
                cb(ACTION_REJECT, idUtf8);
            } else if ([actionId isEqualToString:UNNotificationDefaultActionIdentifier]) {
                if (approvalId.length > 0) {
                    cb(ACTION_OPEN_APPROVAL, idUtf8);
                } else {
                    cb(ACTION_OPEN_CONSOLE, "");
                }
            }
        }
    } @catch (NSException *exception) {
        (void)exception;
    }

    if (completionHandler != nil) {
        completionHandler();
    }
}

@end

static SshMcpNotificationDelegate *g_delegate = nil;

static bool is_running_in_app_bundle(void) {
    NSBundle *bundle = [NSBundle mainBundle];
    if (bundle == nil) {
        return false;
    }
    NSString *bundleId = [bundle bundleIdentifier];
    if (bundleId == nil || bundleId.length == 0) {
        return false;
    }
    NSString *ext = [[[bundle bundleURL] pathExtension] lowercaseString];
    return [ext isEqualToString:@"app"];
}

bool ssh_mcp_macos_toast_init(SshMcpToastActionCallback cb) {
    @autoreleasepool {
        g_callback = cb;
        if (!is_running_in_app_bundle()) {
            g_initialized = false;
            return false;
        }
        @try {
            UNUserNotificationCenter *center =
                [UNUserNotificationCenter currentNotificationCenter];
            if (center == nil) {
                g_initialized = false;
                return false;
            }

            if (g_delegate == nil) {
                g_delegate = [[SshMcpNotificationDelegate alloc] init];
            }
            center.delegate = g_delegate;

            UNNotificationAction *approveAction =
                [UNNotificationAction actionWithIdentifier:kApproveActionId
                                                     title:@"批准"
                                                   options:UNNotificationActionOptionNone];
            UNNotificationAction *rejectAction =
                [UNNotificationAction actionWithIdentifier:kRejectActionId
                                                     title:@"拒绝"
                                                   options:UNNotificationActionOptionDestructive];
            UNNotificationCategory *approvalCategory = [UNNotificationCategory
                categoryWithIdentifier:kApprovalCategoryId
                               actions:@[ approveAction, rejectAction ]
                     intentIdentifiers:@[]
                               options:UNNotificationCategoryOptionNone];

            [center setNotificationCategories:[NSSet setWithObject:approvalCategory]];

            UNAuthorizationOptions opts = UNAuthorizationOptionAlert |
                                          UNAuthorizationOptionSound |
                                          UNAuthorizationOptionBadge;
            [center requestAuthorizationWithOptions:opts
                                  completionHandler:^(BOOL granted, NSError *error) {
                                      (void)granted;
                                      (void)error;
                                  }];

            g_initialized = true;
            return true;
        } @catch (NSException *exception) {
            (void)exception;
            g_initialized = false;
            return false;
        }
    }
}

bool ssh_mcp_macos_toast_show_approval(const char *approval_id,
                                       const char *title,
                                       const char *subtitle,
                                       const char *body) {
    @autoreleasepool {
        if (!g_initialized) {
            return false;
        }
        @try {
            NSString *nsId = safe_nsstring(approval_id);
            if (nsId.length == 0) {
                return false;
            }

            UNMutableNotificationContent *content =
                [[UNMutableNotificationContent alloc] init];
            content.title = safe_nsstring(title);
            content.subtitle = safe_nsstring(subtitle);
            content.body = safe_nsstring(body);
            content.sound = [UNNotificationSound defaultSound];
            content.categoryIdentifier = kApprovalCategoryId;
            content.userInfo = @{ kApprovalIdKey : nsId };

            NSString *reqId = [NSString stringWithFormat:@"approval-%@", nsId];
            UNNotificationRequest *request =
                [UNNotificationRequest requestWithIdentifier:reqId
                                                     content:content
                                                     trigger:nil];

            [[UNUserNotificationCenter currentNotificationCenter]
                addNotificationRequest:request
                 withCompletionHandler:^(NSError *error) {
                     (void)error;
                 }];
            return true;
        } @catch (NSException *exception) {
            (void)exception;
            return false;
        }
    }
}

bool ssh_mcp_macos_toast_show_alert(const char *title, const char *body) {
    @autoreleasepool {
        if (!g_initialized) {
            return false;
        }
        @try {
            UNMutableNotificationContent *content =
                [[UNMutableNotificationContent alloc] init];
            content.title = safe_nsstring(title);
            content.body = safe_nsstring(body);
            content.sound = [UNNotificationSound defaultSound];

            NSString *reqId =
                [NSString stringWithFormat:@"alert-%@", [[NSUUID UUID] UUIDString]];
            UNNotificationRequest *request =
                [UNNotificationRequest requestWithIdentifier:reqId
                                                     content:content
                                                     trigger:nil];

            [[UNUserNotificationCenter currentNotificationCenter]
                addNotificationRequest:request
                 withCompletionHandler:^(NSError *error) {
                     (void)error;
                 }];
            return true;
        } @catch (NSException *exception) {
            (void)exception;
            return false;
        }
    }
}

void ssh_mcp_macos_toast_remove_approval(const char *approval_id) {
    @autoreleasepool {
        if (!g_initialized) {
            return;
        }
        @try {
            NSString *nsId = safe_nsstring(approval_id);
            if (nsId.length == 0) {
                return;
            }
            NSString *reqId = [NSString stringWithFormat:@"approval-%@", nsId];
            UNUserNotificationCenter *center =
                [UNUserNotificationCenter currentNotificationCenter];
            [center removeDeliveredNotificationsWithIdentifiers:@[ reqId ]];
            [center removePendingNotificationRequestsWithIdentifiers:@[ reqId ]];
        } @catch (NSException *exception) {
            (void)exception;
        }
    }
}
