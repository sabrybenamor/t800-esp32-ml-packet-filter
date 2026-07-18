#pragma once

#include <stdint.h>

// ============================================================
// Auto-generated T800 DT-12 policy
// Paper-faithful deployment:
//   Decision Tree -> C conditional chain
//
// Input:
//   x[19] = raw packet-header features, NOT scaled.
//
// Output:
//   0 = bonafide / accept
//   1 = attack / drop
// ============================================================

#define T800_FEATURE_COUNT 19

// Feature order:
// 00: ip.id
// 01: ip.flags.df
// 02: ip.ttl
// 03: ip.len
// 04: ip.dsfield
// 05: tcp.srcport
// 06: tcp.seq
// 07: tcp.len
// 08: tcp.hdr_len
// 09: tcp.flags.fin
// 10: tcp.flags.syn
// 11: tcp.flags.reset
// 12: tcp.flags.push
// 13: tcp.flags.ack
// 14: tcp.flags.urg
// 15: tcp.flags.cwr
// 16: tcp.window_size
// 17: tcp.urgent_pointer
// 18: tcp.options.mss_val

static inline int t800_dt12_predict(const float x[T800_FEATURE_COUNT])
{
    // Node 0: ip.ttl
    if (x[2] <= 44.5f) {
        // Node 1: ip.ttl
        if (x[2] <= 38.5f) {
            // Node 2: tcp.srcport
            if (x[5] <= 916.5f) {
                // Leaf node 3, counts=[1.0, 0.0], attack_prob=0
                return 0;
            } else {
                // Node 4: tcp.options.mss_val
                if (x[18] <= 1446.0f) {
                    // Node 5: ip.dsfield
                    if (x[4] <= 112.0f) {
                        // Node 6: tcp.window_size
                        if (x[16] <= 61138.0f) {
                            // Node 7: tcp.options.mss_val
                            if (x[18] <= 1438.0f) {
                                // Node 8: ip.len
                                if (x[3] <= 42.0f) {
                                    // Node 9: ip.ttl
                                    if (x[2] <= 35.5f) {
                                        // Leaf node 10, counts=[0.0, 1.0], attack_prob=1
                                        return 1;
                                    } else {
                                        // Node 11: tcp.srcport
                                        if (x[5] <= 61956.5f) {
                                            // Leaf node 12, counts=[0.0, 1.0], attack_prob=1
                                            return 1;
                                        } else {
                                            // Node 13: tcp.srcport
                                            if (x[5] <= 63006.0f) {
                                                // Leaf node 14, counts=[1.0, 0.0], attack_prob=0
                                                return 0;
                                            } else {
                                                // Leaf node 15, counts=[0.0, 1.0], attack_prob=1
                                                return 1;
                                            }
                                        }
                                    }
                                } else {
                                    // Node 16: tcp.window_size
                                    if (x[16] <= 12288.0f) {
                                        // Node 17: tcp.window_size
                                        if (x[16] <= 146.0f) {
                                            // Leaf node 18, counts=[0.0, 1.0], attack_prob=1
                                            return 1;
                                        } else {
                                            // Node 19: ip.id
                                            if (x[0] <= 46563.0f) {
                                                // Leaf node 20, counts=[1.0, 0.0], attack_prob=0
                                                return 0;
                                            } else {
                                                // Leaf node 21, counts=[0.0, 1.0], attack_prob=1
                                                return 1;
                                            }
                                        }
                                    } else {
                                        // Leaf node 22, counts=[0.0, 1.0], attack_prob=1
                                        return 1;
                                    }
                                }
                            } else {
                                // Leaf node 23, counts=[1.0, 0.0], attack_prob=0
                                return 0;
                            }
                        } else {
                            // Leaf node 24, counts=[0.0, 1.0], attack_prob=1
                            return 1;
                        }
                    } else {
                        // Leaf node 25, counts=[1.0, 0.0], attack_prob=0
                        return 0;
                    }
                } else {
                    // Node 26: ip.len
                    if (x[3] <= 52.0f) {
                        // Node 27: tcp.window_size
                        if (x[16] <= 1536.0f) {
                            // Node 28: ip.ttl
                            if (x[2] <= 28.5f) {
                                // Node 29: ip.ttl
                                if (x[2] <= 20.5f) {
                                    // Leaf node 30, counts=[0.0, 1.0], attack_prob=1
                                    return 1;
                                } else {
                                    // Node 31: tcp.srcport
                                    if (x[5] <= 51842.5f) {
                                        // Node 32: ip.id
                                        if (x[0] <= 42787.5f) {
                                            // Leaf node 33, counts=[0.0, 1.0], attack_prob=1
                                            return 1;
                                        } else {
                                            // Node 34: ip.id
                                            if (x[0] <= 42944.5f) {
                                                // Node 35: tcp.srcport
                                                if (x[5] <= 42756.5f) {
                                                    // Leaf node 36, counts=[1.0, 0.0], attack_prob=0
                                                    return 0;
                                                } else {
                                                    // Leaf node 37, counts=[0.0, 1.0], attack_prob=1
                                                    return 1;
                                                }
                                            } else {
                                                // Node 38: ip.id
                                                if (x[0] <= 47773.5f) {
                                                    // Leaf node 39, counts=[0.01, 0.99], attack_prob=0.99
                                                    return 1;
                                                } else {
                                                    // Leaf node 40, counts=[0.0, 1.0], attack_prob=1
                                                    return 1;
                                                }
                                            }
                                        }
                                    } else {
                                        // Node 41: tcp.srcport
                                        if (x[5] <= 58718.5f) {
                                            // Leaf node 42, counts=[1.0, 0.0], attack_prob=0
                                            return 0;
                                        } else {
                                            // Leaf node 43, counts=[0.0, 1.0], attack_prob=1
                                            return 1;
                                        }
                                    }
                                }
                            } else {
                                // Node 44: tcp.srcport
                                if (x[5] <= 50265.5f) {
                                    // Node 45: tcp.srcport
                                    if (x[5] <= 35991.5f) {
                                        // Leaf node 46, counts=[1.0, 0.0], attack_prob=0
                                        return 0;
                                    } else {
                                        // Node 47: tcp.srcport
                                        if (x[5] <= 36115.0f) {
                                            // Leaf node 48, counts=[0.0, 1.0], attack_prob=1
                                            return 1;
                                        } else {
                                            // Node 49: tcp.srcport
                                            if (x[5] <= 38816.0f) {
                                                // Leaf node 50, counts=[1.0, 0.0], attack_prob=0
                                                return 0;
                                            } else {
                                                // Node 51: tcp.srcport
                                                if (x[5] <= 39167.0f) {
                                                    // Leaf node 52, counts=[0.0, 1.0], attack_prob=1
                                                    return 1;
                                                } else {
                                                    // Leaf node 53, counts=[0.027184466019417475, 0.9728155339805825], attack_prob=0.972815534
                                                    return 1;
                                                }
                                            }
                                        }
                                    }
                                } else {
                                    // Leaf node 54, counts=[1.0, 0.0], attack_prob=0
                                    return 0;
                                }
                            }
                        } else {
                            // Leaf node 55, counts=[1.0, 0.0], attack_prob=0
                            return 0;
                        }
                    } else {
                        // Node 56: ip.ttl
                        if (x[2] <= 36.5f) {
                            // Leaf node 57, counts=[0.0, 1.0], attack_prob=1
                            return 1;
                        } else {
                            // Node 58: tcp.window_size
                            if (x[16] <= 28041.5f) {
                                // Leaf node 59, counts=[0.0, 1.0], attack_prob=1
                                return 1;
                            } else {
                                // Leaf node 60, counts=[1.0, 0.0], attack_prob=0
                                return 0;
                            }
                        }
                    }
                }
            }
        } else {
            // Node 61: tcp.options.mss_val
            if (x[18] <= 1444.0f) {
                // Node 62: tcp.window_size
                if (x[16] <= 507.0f) {
                    // Node 63: tcp.flags.ack
                    if (x[13] <= 0.5f) {
                        // Node 64: ip.ttl
                        if (x[2] <= 40.0f) {
                            // Node 65: ip.id
                            if (x[0] <= 7090.0f) {
                                // Leaf node 66, counts=[1.0, 0.0], attack_prob=0
                                return 0;
                            } else {
                                // Leaf node 67, counts=[0.0, 1.0], attack_prob=1
                                return 1;
                            }
                        } else {
                            // Node 68: ip.ttl
                            if (x[2] <= 43.5f) {
                                // Node 69: tcp.srcport
                                if (x[5] <= 55334.5f) {
                                    // Node 70: tcp.srcport
                                    if (x[5] <= 38861.5f) {
                                        // Node 71: tcp.srcport
                                        if (x[5] <= 38076.0f) {
                                            // Leaf node 72, counts=[0.0, 1.0], attack_prob=1
                                            return 1;
                                        } else {
                                            // Leaf node 73, counts=[1.0, 0.0], attack_prob=0
                                            return 0;
                                        }
                                    } else {
                                        // Leaf node 74, counts=[0.0, 1.0], attack_prob=1
                                        return 1;
                                    }
                                } else {
                                    // Node 75: tcp.srcport
                                    if (x[5] <= 57224.5f) {
                                        // Leaf node 76, counts=[1.0, 0.0], attack_prob=0
                                        return 0;
                                    } else {
                                        // Leaf node 77, counts=[0.0, 1.0], attack_prob=1
                                        return 1;
                                    }
                                }
                            } else {
                                // Leaf node 78, counts=[0.0, 1.0], attack_prob=1
                                return 1;
                            }
                        }
                    } else {
                        // Leaf node 79, counts=[1.0, 0.0], attack_prob=0
                        return 0;
                    }
                } else {
                    // Node 80: tcp.window_size
                    if (x[16] <= 514.5f) {
                        // Leaf node 81, counts=[0.0, 1.0], attack_prob=1
                        return 1;
                    } else {
                        // Node 82: tcp.hdr_len
                        if (x[8] <= 30.0f) {
                            // Node 83: tcp.window_size
                            if (x[16] <= 1041.0f) {
                                // Node 84: tcp.window_size
                                if (x[16] <= 968.5f) {
                                    // Leaf node 85, counts=[1.0, 0.0], attack_prob=0
                                    return 0;
                                } else {
                                    // Leaf node 86, counts=[0.0, 1.0], attack_prob=1
                                    return 1;
                                }
                            } else {
                                // Node 87: tcp.window_size
                                if (x[16] <= 62406.0f) {
                                    // Leaf node 88, counts=[1.0, 0.0], attack_prob=0
                                    return 0;
                                } else {
                                    // Node 89: tcp.window_size
                                    if (x[16] <= 63205.0f) {
                                        // Leaf node 90, counts=[0.0, 1.0], attack_prob=1
                                        return 1;
                                    } else {
                                        // Leaf node 91, counts=[1.0, 0.0], attack_prob=0
                                        return 0;
                                    }
                                }
                            }
                        } else {
                            // Node 92: tcp.window_size
                            if (x[16] <= 15492.0f) {
                                // Leaf node 93, counts=[1.0, 0.0], attack_prob=0
                                return 0;
                            } else {
                                // Node 94: tcp.window_size
                                if (x[16] <= 65023.5f) {
                                    // Node 95: tcp.options.mss_val
                                    if (x[18] <= 1423.0f) {
                                        // Node 96: tcp.window_size
                                        if (x[16] <= 46784.0f) {
                                            // Node 97: ip.len
                                            if (x[3] <= 56.0f) {
                                                // Node 98: tcp.window_size
                                                if (x[16] <= 28128.0f) {
                                                    // Leaf node 99, counts=[0.0, 1.0], attack_prob=1
                                                    return 1;
                                                } else {
                                                    // Leaf node 100, counts=[1.0, 0.0], attack_prob=0
                                                    return 0;
                                                }
                                            } else {
                                                // Leaf node 101, counts=[1.0, 0.0], attack_prob=0
                                                return 0;
                                            }
                                        } else {
                                            // Leaf node 102, counts=[0.0, 1.0], attack_prob=1
                                            return 1;
                                        }
                                    } else {
                                        // Leaf node 103, counts=[0.0, 1.0], attack_prob=1
                                        return 1;
                                    }
                                } else {
                                    // Node 104: ip.id
                                    if (x[0] <= 4748.0f) {
                                        // Leaf node 105, counts=[0.0, 1.0], attack_prob=1
                                        return 1;
                                    } else {
                                        // Leaf node 106, counts=[1.0, 0.0], attack_prob=0
                                        return 0;
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                // Node 107: tcp.window_size
                if (x[16] <= 11396.0f) {
                    // Node 108: ip.ttl
                    if (x[2] <= 39.5f) {
                        // Node 109: tcp.srcport
                        if (x[5] <= 36064.0f) {
                            // Leaf node 110, counts=[1.0, 0.0], attack_prob=0
                            return 0;
                        } else {
                            // Node 111: tcp.srcport
                            if (x[5] <= 36095.0f) {
                                // Leaf node 112, counts=[0.0, 1.0], attack_prob=1
                                return 1;
                            } else {
                                // Node 113: tcp.srcport
                                if (x[5] <= 46175.0f) {
                                    // Node 114: tcp.srcport
                                    if (x[5] <= 46167.0f) {
                                        // Node 115: tcp.srcport
                                        if (x[5] <= 38977.0f) {
                                            // Node 116: tcp.srcport
                                            if (x[5] <= 38911.0f) {
                                                // Leaf node 117, counts=[1.0, 0.0], attack_prob=0
                                                return 0;
                                            } else {
                                                // Leaf node 118, counts=[0.0, 1.0], attack_prob=1
                                                return 1;
                                            }
                                        } else {
                                            // Leaf node 119, counts=[1.0, 0.0], attack_prob=0
                                            return 0;
                                        }
                                    } else {
                                        // Leaf node 120, counts=[0.0, 1.0], attack_prob=1
                                        return 1;
                                    }
                                } else {
                                    // Leaf node 121, counts=[1.0, 0.0], attack_prob=0
                                    return 0;
                                }
                            }
                        }
                    } else {
                        // Leaf node 122, counts=[1.0, 0.0], attack_prob=0
                        return 0;
                    }
                } else {
                    // Node 123: tcp.window_size
                    if (x[16] <= 63920.0f) {
                        // Node 124: tcp.window_size
                        if (x[16] <= 28041.5f) {
                            // Node 125: ip.dsfield
                            if (x[4] <= 1.5f) {
                                // Node 126: ip.len
                                if (x[3] <= 52.0f) {
                                    // Leaf node 127, counts=[1.0, 0.0], attack_prob=0
                                    return 0;
                                } else {
                                    // Node 128: ip.id
                                    if (x[0] <= 3101.5f) {
                                        // Node 129: ip.id
                                        if (x[0] <= 3016.0f) {
                                            // Leaf node 130, counts=[0.0, 1.0], attack_prob=1
                                            return 1;
                                        } else {
                                            // Leaf node 131, counts=[1.0, 0.0], attack_prob=0
                                            return 0;
                                        }
                                    } else {
                                        // Node 132: ip.id
                                        if (x[0] <= 56500.0f) {
                                            // Leaf node 133, counts=[0.0, 1.0], attack_prob=1
                                            return 1;
                                        } else {
                                            // Node 134: ip.id
                                            if (x[0] <= 56667.0f) {
                                                // Leaf node 135, counts=[1.0, 0.0], attack_prob=0
                                                return 0;
                                            } else {
                                                // Leaf node 136, counts=[0.0, 1.0], attack_prob=1
                                                return 1;
                                            }
                                        }
                                    }
                                }
                            } else {
                                // Leaf node 137, counts=[1.0, 0.0], attack_prob=0
                                return 0;
                            }
                        } else {
                            // Leaf node 138, counts=[1.0, 0.0], attack_prob=0
                            return 0;
                        }
                    } else {
                        // Node 139: ip.ttl
                        if (x[2] <= 43.5f) {
                            // Node 140: ip.ttl
                            if (x[2] <= 40.0f) {
                                // Leaf node 141, counts=[1.0, 0.0], attack_prob=0
                                return 0;
                            } else {
                                // Leaf node 142, counts=[0.0, 1.0], attack_prob=1
                                return 1;
                            }
                        } else {
                            // Leaf node 143, counts=[1.0, 0.0], attack_prob=0
                            return 0;
                        }
                    }
                }
            }
        }
    } else {
        // Node 144: ip.ttl
        if (x[2] <= 200.5f) {
            // Leaf node 145, counts=[1.0, 0.0], attack_prob=0
            return 0;
        } else {
            // Node 146: ip.ttl
            if (x[2] <= 229.5f) {
                // Node 147: tcp.srcport
                if (x[5] <= 1034.5f) {
                    // Leaf node 148, counts=[1.0, 0.0], attack_prob=0
                    return 0;
                } else {
                    // Node 149: ip.flags.df
                    if (x[1] <= 0.5f) {
                        // Node 150: ip.id
                        if (x[0] <= 9328.0f) {
                            // Node 151: ip.id
                            if (x[0] <= 9314.5f) {
                                // Leaf node 152, counts=[0.0, 1.0], attack_prob=1
                                return 1;
                            } else {
                                // Leaf node 153, counts=[1.0, 0.0], attack_prob=0
                                return 0;
                            }
                        } else {
                            // Leaf node 154, counts=[0.0, 1.0], attack_prob=1
                            return 1;
                        }
                    } else {
                        // Node 155: tcp.srcport
                        if (x[5] <= 6661.0f) {
                            // Leaf node 156, counts=[0.0, 1.0], attack_prob=1
                            return 1;
                        } else {
                            // Leaf node 157, counts=[1.0, 0.0], attack_prob=0
                            return 0;
                        }
                    }
                }
            } else {
                // Node 158: ip.ttl
                if (x[2] <= 231.5f) {
                    // Node 159: tcp.window_size
                    if (x[16] <= 3.5f) {
                        // Node 160: tcp.srcport
                        if (x[5] <= 13253.0f) {
                            // Leaf node 161, counts=[0.0, 1.0], attack_prob=1
                            return 1;
                        } else {
                            // Leaf node 162, counts=[1.0, 0.0], attack_prob=0
                            return 0;
                        }
                    } else {
                        // Leaf node 163, counts=[1.0, 0.0], attack_prob=0
                        return 0;
                    }
                } else {
                    // Leaf node 164, counts=[1.0, 0.0], attack_prob=0
                    return 0;
                }
            }
        }
    }

    /* Defensive fallback return */
    return 0;

}
